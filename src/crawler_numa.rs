//! NUMA-aware admission lanes for crawler page work.
//!
//! Lanes provide topology-weighted concurrency hints and bounded per-node
//! admission. They do not claim CPU affinity or memory binding: Tokio owns
//! task placement, and the scheduler remains correct on portable/WASM targets.

use crate::chaos_scheduler::ChaosSchedulerContext;
use crate::numa::NumaTopology;
use crate::worker_policy::WorkerDirective;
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
    active: Arc<AtomicUsize>,
    permits: Arc<Semaphore>,
}

pub struct CrawlerNumaAdvisor {
    lanes: Vec<Arc<Lane>>,
    numa_enabled: bool,
    max_concurrency: usize,
    chaos_tiebreaker_enabled: std::sync::atomic::AtomicBool,
}

pub struct CrawlerNumaPermit {
    node_id: u32,
    numa_enabled: bool,
    active: Arc<AtomicUsize>,
    _permit: OwnedSemaphorePermit,
}

impl CrawlerNumaAdvisor {
    pub fn discover(max_concurrency: usize) -> Self {
        let topology =
            NumaTopology::discover().unwrap_or_else(|_| NumaTopology::portable_fallback());
        Self::from_topology(topology, max_concurrency)
    }

    pub fn from_topology(topology: NumaTopology, max_concurrency: usize) -> Self {
        let concurrency = max_concurrency.max(1);
        let mut nodes: Vec<_> = topology
            .nodes
            .iter()
            .filter(|node| !node.cpus.is_empty())
            .collect();
        if nodes.is_empty() {
            nodes = topology.nodes.first().into_iter().collect();
        }
        // Never create more active lanes than the global concurrency budget.
        // If the machine exposes more nodes than crawler slots, prefer the
        // CPU-rich nodes; all page work is still covered by the global cap.
        nodes.sort_by_key(|node| std::cmp::Reverse(node.cpus.len()));
        nodes.truncate(concurrency);
        let total_cpus = nodes
            .iter()
            .map(|node| node.cpus.len().max(1))
            .sum::<usize>();
        let mut capacities = vec![1usize; nodes.len()];
        let remaining = concurrency.saturating_sub(nodes.len());
        let mut assigned_extra = 0usize;
        for (index, node) in nodes.iter().enumerate() {
            let share = remaining.saturating_mul(node.cpus.len().max(1)) / total_cpus.max(1);
            capacities[index] = capacities[index].saturating_add(share);
            assigned_extra = assigned_extra.saturating_add(share);
        }
        let mut remainder = remaining.saturating_sub(assigned_extra);
        let mut index = 0usize;
        while remainder > 0 && !capacities.is_empty() {
            let lane_count = capacities.len();
            capacities[index % lane_count] += 1;
            index += 1;
            remainder -= 1;
        }
        let mut lanes = Vec::with_capacity(nodes.len().max(1));
        for (node, capacity) in nodes.into_iter().zip(capacities) {
            lanes.push(Arc::new(Lane {
                node_id: node.id,
                capacity,
                active: Arc::new(AtomicUsize::new(0)),
                permits: Arc::new(Semaphore::new(capacity)),
            }));
        }
        if lanes.is_empty() {
            lanes.push(Arc::new(Lane {
                node_id: 0,
                capacity: concurrency,
                active: Arc::new(AtomicUsize::new(0)),
                permits: Arc::new(Semaphore::new(concurrency)),
            }));
        }
        Self {
            lanes,
            numa_enabled: topology.numa_enabled,
            max_concurrency: concurrency,
            chaos_tiebreaker_enabled: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Return a conservative admission target from host memory pressure.
    /// This limits only new page-task admission; it never revokes in-flight work
    /// or changes the configured hard semaphore ceiling.
    pub fn recommended_concurrency(&self) -> usize {
        let Some((available, total)) = available_memory_bytes() else {
            return self.max_concurrency;
        };
        concurrency_for_memory(self.max_concurrency, available, total)
    }

    /// Select the least-loaded lane relative to its CPU-weighted capacity.
    /// The load reservation is made before awaiting, preventing a burst of
    /// concurrent callers from all selecting the same apparently idle lane.
    pub async fn acquire(&self) -> CrawlerNumaPermit {
        self.acquire_with_context(None).await
    }

    /// Acquire a lane using a caller-owned deterministic Chaos Engine context.
    ///
    /// Calling this method explicitly opts into chaos tie-breaking for this
    /// admission. The supplied context is used only when multiple lanes have
    /// the same measured load/capacity score; it cannot override lane load or
    /// capacity ranking. The context borrow ends before semaphore waiting.
    pub async fn acquire_with_chaos_context(
        &self,
        context: &mut ChaosSchedulerContext,
    ) -> CrawlerNumaPermit {
        self.acquire_with_context(Some(context)).await
    }

    async fn acquire_with_context(
        &self,
        chaos_context: Option<&mut ChaosSchedulerContext>,
    ) -> CrawlerNumaPermit {
        // Keep the common path allocation-free: crawler lane counts are
        // normally small. Fall back to heap storage only for unusually large
        // topologies, while still sampling each active counter exactly once.
        const INLINE_LANE_LIMIT: usize = 256;
        let mut inline_scores = [0usize; INLINE_LANE_LIMIT];
        let mut overflow_scores = Vec::new();
        let scores: &mut [usize] = if self.lanes.len() <= INLINE_LANE_LIMIT {
            &mut inline_scores[..self.lanes.len()]
        } else {
            overflow_scores.resize(self.lanes.len(), 0);
            &mut overflow_scores
        };
        for (score, lane) in scores.iter_mut().zip(&self.lanes) {
            let active = lane.active.load(Ordering::Relaxed);
            *score = active.saturating_mul(1024) / lane.capacity.max(1);
        }

        let minimum = scores.iter().copied().min().unwrap_or(0);
        let tied = scores.iter().filter(|score| **score == minimum).count();
        let selected_tie = match chaos_context {
            Some(context) => context.next_tie_index(tied),
            None if self.chaos_tiebreaker_enabled.load(Ordering::Relaxed) => {
                crate::chaos_scheduler::next_tie_index(tied)
            }
            None => 0,
        };
        let lane = self
            .lanes
            .iter()
            .zip(scores.iter())
            .filter(|(_, score)| **score == minimum)
            .nth(selected_tie)
            .or_else(|| {
                self.lanes
                    .iter()
                    .zip(scores.iter())
                    .find(|(_, score)| **score == minimum)
            })
            .map(|(lane, _)| lane.clone())
            .or_else(|| self.lanes.first().cloned())
            .unwrap_or_else(|| {
                Arc::new(Lane {
                    node_id: 0,
                    capacity: 1,
                    active: Arc::new(AtomicUsize::new(0)),
                    permits: Arc::new(Semaphore::new(1)),
                })
            });
        lane.active.fetch_add(1, Ordering::AcqRel);
        match lane.permits.clone().acquire_owned().await {
            Ok(permit) => CrawlerNumaPermit {
                node_id: lane.node_id,
                numa_enabled: self.numa_enabled,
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
                    numa_enabled: self.numa_enabled,
                    active: Arc::new(AtomicUsize::new(1)),
                    _permit: permit,
                }
            }
        }
    }

    /// Enable the Lorenz signal only as a tie-breaker between equally loaded
    /// lanes. Queue pressure and NUMA-locality scoring always take precedence.
    /// Disabled by default; no page fetch or extraction work is affected.
    pub fn set_chaos_tiebreaker_enabled(&self, enabled: bool) {
        self.chaos_tiebreaker_enabled
            .store(enabled, Ordering::Release);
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

    /// Return a node hint only when the host exposes more than one NUMA node.
    pub fn placement_node_hint(&self) -> Option<u32> {
        self.numa_enabled.then_some(self.node_id)
    }

    /// Build broker intent for an optional inference subtask associated with
    /// this crawler lane. The node remains advisory; it never promises that
    /// accelerator memory is physically local to a CPU NUMA node.
    pub fn inference_directive(&self) -> WorkerDirective {
        WorkerDirective::inference_on_numa_node(Some(self.node_id), None)
    }
}

impl Drop for CrawlerNumaPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn concurrency_for_memory(maximum: usize, available: u64, total: u64) -> usize {
    if total == 0 {
        return maximum.max(1);
    }
    let percent = available.saturating_mul(100) / total;
    let fraction = if percent < 10 {
        25
    } else if percent < 20 {
        50
    } else if percent < 35 {
        75
    } else {
        100
    };
    (maximum.max(1).saturating_mul(fraction) / 100).max(1)
}

#[cfg(target_os = "linux")]
fn available_memory_bytes() -> Option<(u64, u64)> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    let mut total_kib = None;
    let mut available_kib = None;
    for line in meminfo.lines() {
        if let Some(value) = line.strip_prefix("MemTotal:") {
            total_kib = value.split_whitespace().next()?.parse::<u64>().ok();
        } else if let Some(value) = line.strip_prefix("MemAvailable:") {
            available_kib = value.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    Some((
        available_kib?.checked_mul(1024)?,
        total_kib?.checked_mul(1024)?,
    ))
}

#[cfg(target_os = "macos")]
fn available_memory_bytes() -> Option<(u64, u64)> {
    use std::ffi::{c_char, c_int, c_void};

    #[link(name = "System")]
    unsafe extern "C" {
        // Returns the memory currently available to this process before the
        // system is expected to apply memory-pressure termination/reclamation.
        fn os_proc_available_memory() -> usize;
        fn sysctlbyname(
            name: *const c_char,
            old_value: *mut c_void,
            old_length: *mut usize,
            new_value: *mut c_void,
            new_length: usize,
        ) -> c_int;
    }

    let mut total_bytes = 0u64;
    let mut total_length = std::mem::size_of::<u64>();
    // SAFETY: the name is NUL-terminated and the output buffer/length are valid.
    let result = unsafe {
        sysctlbyname(
            c"hw.memsize".as_ptr(),
            (&mut total_bytes as *mut u64).cast(),
            &mut total_length,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 || total_length != std::mem::size_of::<u64>() || total_bytes == 0 {
        return None;
    }

    // This is a process-available estimate, not a physical page-placement
    // observation. Missing telemetry leaves the configured concurrency intact.
    let available_bytes = unsafe { os_proc_available_memory() } as u64;
    Some((available_bytes.min(total_bytes), total_bytes))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn available_memory_bytes() -> Option<(u64, u64)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::numa::{NumaNode, TopologySource};

    fn topology() -> NumaTopology {
        NumaTopology {
            nodes: vec![
                NumaNode {
                    id: 0,
                    cpus: vec![0, 1, 2, 3],
                    memory_bytes: Some(8 << 30),
                },
                NumaNode {
                    id: 1,
                    cpus: vec![4, 5, 6, 7],
                    memory_bytes: Some(8 << 30),
                },
            ],
            source: TopologySource::LinuxSysfs,
            numa_enabled: true,
        }
    }

    #[test]
    fn memory_pressure_scales_admission_without_zeroing_capacity() {
        assert_eq!(concurrency_for_memory(16, 5, 100), 4);
        assert_eq!(concurrency_for_memory(16, 15, 100), 8);
        assert_eq!(concurrency_for_memory(16, 30, 100), 12);
        assert_eq!(concurrency_for_memory(16, 60, 100), 16);
        assert_eq!(concurrency_for_memory(1, 0, 100), 1);
        assert_eq!(concurrency_for_memory(8, 1, 0), 8);
    }

    #[tokio::test]
    async fn lanes_are_bounded_and_report_active_work() {
        let advisor = CrawlerNumaAdvisor::from_topology(topology(), 4);
        let permit = advisor.acquire().await;
        assert_eq!(
            advisor
                .snapshot()
                .iter()
                .map(|lane| lane.active)
                .sum::<usize>(),
            1
        );
        drop(permit);
        assert_eq!(
            advisor
                .snapshot()
                .iter()
                .map(|lane| lane.active)
                .sum::<usize>(),
            0
        );
        assert!(advisor.snapshot().iter().all(|lane| lane.lane_capacity > 0));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_acquisition_with_chaos_disabled_does_not_panic() {
        let advisor = Arc::new(CrawlerNumaAdvisor::from_topology(topology(), 4));
        let mut tasks = Vec::new();

        for _ in 0..8 {
            let advisor = advisor.clone();
            tasks.push(tokio::spawn(async move {
                for _ in 0..256 {
                    let permit = advisor.acquire().await;
                    tokio::task::yield_now().await;
                    drop(permit);
                }
            }));
        }

        for task in tasks {
            task.await
                .expect("concurrent lane acquisition task panicked");
        }

        assert!(advisor.snapshot().iter().all(|lane| lane.active == 0));
    }

    #[tokio::test]
    async fn caller_owned_chaos_context_replays_equal_lane_choices() {
        let left_advisor = CrawlerNumaAdvisor::from_topology(topology(), 2);
        let right_advisor = CrawlerNumaAdvisor::from_topology(topology(), 2);
        let mut left_context = ChaosSchedulerContext::new(0xA11CE);
        let mut right_context = ChaosSchedulerContext::new(0xA11CE);
        let mut left_nodes = Vec::new();
        let mut right_nodes = Vec::new();

        // Releasing each permit returns both advisors to an exact two-lane
        // tie, making the caller-owned context the only changing input.
        for _ in 0..256 {
            let left = left_advisor
                .acquire_with_chaos_context(&mut left_context)
                .await;
            left_nodes.push(left.node_id());
            drop(left);

            let right = right_advisor
                .acquire_with_chaos_context(&mut right_context)
                .await;
            right_nodes.push(right.node_id());
            drop(right);
        }

        assert_eq!(left_nodes, right_nodes);
        assert!(left_nodes.iter().all(|node| *node <= 1));
        assert!(left_advisor.snapshot().iter().all(|lane| lane.active == 0));
        assert!(right_advisor.snapshot().iter().all(|lane| lane.active == 0));
    }

    #[tokio::test]
    async fn caller_owned_chaos_context_cannot_override_a_lower_load_lane() {
        let advisor = CrawlerNumaAdvisor::from_topology(topology(), 4);
        let occupied = advisor.acquire().await;
        let mut context = ChaosSchedulerContext::new(u64::MAX);
        let selected = advisor.acquire_with_chaos_context(&mut context).await;

        assert_ne!(selected.node_id(), occupied.node_id());
        drop(selected);
        drop(occupied);
        assert!(advisor.snapshot().iter().all(|lane| lane.active == 0));
    }

    #[test]
    fn lane_capacities_never_exceed_global_concurrency() {
        let advisor = CrawlerNumaAdvisor::from_topology(topology(), 1);
        let lanes = advisor.snapshot();
        assert_eq!(lanes.len(), 1);
        assert_eq!(
            lanes.iter().map(|lane| lane.lane_capacity).sum::<usize>(),
            1
        );
    }

    #[tokio::test]
    async fn fallback_topology_has_a_working_lane() {
        let advisor = CrawlerNumaAdvisor::from_topology(NumaTopology::portable_fallback(), 2);
        let permit = advisor.acquire().await;
        assert_eq!(advisor.snapshot().len(), 1);
        assert_eq!(permit.node_id(), 0);
    }
}
