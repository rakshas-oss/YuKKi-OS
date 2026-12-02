//! NUMA-aware admission lanes for crawler page work.
//!
//! Lanes provide topology-weighted concurrency hints and bounded per-node
//! admission. They do not claim CPU affinity or memory binding: Tokio owns
//! task placement, and the scheduler remains correct on portable/WASM targets.

use crate::numa::NumaTopology;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrawlerNumaSnapshot {
    pub node_id: u32,
    pub active: usize,
    pub lane_capacity: usize,
    pub numa_enabled: bool,
}

struct Lane {
    node_id: u32,
    capacity: usize,
    active: AtomicUsize,
    permits: Arc<Semaphore>,
}

pub struct CrawlerNumaAdvisor {
    lanes: Vec<Arc<Lane>>,
    numa_enabled: bool,
}

pub struct CrawlerNumaPermit {
    node_id: u32,
    active: Arc<AtomicUsize>,
    _permit: OwnedSemaphorePermit,
}

impl CrawlerNumaAdvisor {
    pub fn discover(max_concurrency: usize) -> Self {
        let topology = NumaTopology::discover()
            .unwrap_or_else(|_| NumaTopology::portable_fallback());
        Self::from_topology(topology, max_concurrency)
    }

    pub fn from_topology(topology: NumaTopology, max_concurrency: usize) -> Self {
        let concurrency = max_concurrency.max(1);
        let nodes: Vec<_> = topology
            .nodes
            .iter()
            .filter(|node| !node.cpus.is_empty())
            .collect();
        let nodes = if nodes.is_empty() {
            vec![topology.nodes.first()].into_iter().flatten().collect()
        } else {
            nodes
        };
        let total_cpus = nodes.iter().map(|node| node.cpus.len().max(1)).sum::<usize>();
        let mut assigned = 0usize;
        let mut lanes = Vec::with_capacity(nodes.len().max(1));
        for (index, node) in nodes.iter().enumerate() {
            let remaining_nodes = nodes.len().saturating_sub(index + 1);
            let weighted = ((concurrency.saturating_mul(node.cpus.len().max(1)))
                / total_cpus.max(1))
                .max(1);
            let capacity = if remaining_nodes == 0 {
                concurrency.saturating_sub(assigned).max(1)
            } else {
                weighted.min(concurrency.saturating_sub(assigned).max(1))
            };
            assigned = assigned.saturating_add(capacity);
            lanes.push(Arc::new(Lane {
                node_id: node.id,
                capacity,
                active: AtomicUsize::new(0),
                permits: Arc::new(Semaphore::new(capacity)),
            }));
        }
        if lanes.is_empty() {
            lanes.push(Arc::new(Lane {
                node_id: 0,
                capacity: concurrency,
                active: AtomicUsize::new(0),
                permits: Arc::new(Semaphore::new(concurrency)),
            }));
        }
        Self {
            lanes,
            numa_enabled: topology.numa_enabled,
        }
    }

    /// Select the least-loaded lane relative to its CPU-weighted capacity.
    /// The load reservation is made before awaiting, preventing a burst of
    /// concurrent callers from all selecting the same apparently idle lane.
    pub async fn acquire(&self) -> CrawlerNumaPermit {
        let lane = self
            .lanes
            .iter()
            .min_by_key(|lane| {
                lane.active
                    .load(Ordering::Relaxed)
                    .saturating_mul(1024)
                    / lane.capacity.max(1)
            })
            .expect("advisor always has a fallback lane")
            .clone();
        lane.active.fetch_add(1, Ordering::AcqRel);
        match lane.permits.clone().acquire_owned().await {
            Ok(permit) => CrawlerNumaPermit {
                node_id: lane.node_id,
                active: lane.active.clone(),
                _permit: permit,
            },
            Err(_) => {
                lane.active.fetch_sub(1, Ordering::AcqRel);
                // A closed lane is not expected during crawler lifetime.
                // Retry on a fresh portable lane rather than hanging.
                let fallback = Arc::new(Semaphore::new(1));
                let permit = fallback.acquire_owned().await.expect("fresh semaphore");
                CrawlerNumaPermit {
                    node_id: lane.node_id,
                    active: lane.active.clone(),
                    _permit: permit,
                }
            }
        }
    }

    pub fn snapshot(&self) -> Vec<CrawlerNumaSnapshot> {
        self.lanes
            .iter()
            .map(|lane| CrawlerNumaSnapshot {
                node_id: lane.node_id,
                active: lane.active.load(Ordering::Acquire),
                lane_capacity: lane.capacity,
                numa_enabled: self.numa_enabled,
            })
            .collect()
    }
}

impl CrawlerNumaPermit {
    pub fn node_id(&self) -> u32 {
        self.node_id
    }
}

impl Drop for CrawlerNumaPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::numa::{NumaNode, TopologySource};

    fn topology() -> NumaTopology {
        NumaTopology {
            nodes: vec![
                NumaNode { id: 0, cpus: vec![0, 1, 2, 3], memory_bytes: Some(8 << 30) },
                NumaNode { id: 1, cpus: vec![4, 5, 6, 7], memory_bytes: Some(8 << 30) },
            ],
            source: TopologySource::LinuxSysfs,
            numa_enabled: true,
        }
    }

    #[tokio::test]
    async fn lanes_are_bounded_and_report_active_work() {
        let advisor = CrawlerNumaAdvisor::from_topology(topology(), 4);
        let permit = advisor.acquire().await;
        assert!(advisor.snapshot().iter().map(|lane| lane.active).sum::<usize>() == 1);
        drop(permit);
        assert_eq!(advisor.snapshot().iter().map(|lane| lane.active).sum::<usize>(), 0);
        assert!(advisor.snapshot().iter().all(|lane| lane.lane_capacity > 0));
    }

    #[tokio::test]
    async fn fallback_topology_has_a_working_lane() {
        let advisor = CrawlerNumaAdvisor::from_topology(NumaTopology::portable_fallback(), 2);
        let permit = advisor.acquire().await;
        assert_eq!(advisor.snapshot().len(), 1);
        assert_eq!(permit.node_id(), 0);
    }
}
