//! Memory-first crawler broker.
//!
//! The data plane moves Arc references to already-owned payloads; it never
//! serializes or clones payload bytes. Queues are fixed at construction and
//! bounded per user domain, NUMA node and lane. The existing MPMC primitive
//! currently uses a short mutex critical section, so this module makes no
//! lock-free claim. Sharding limits contention without putting control-plane
//! work on the publication path.

use crate::{
    mpmc::{BoundedMpmc, SendError},
    numa::NumaTopology,
};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

pub const CRAWLER_BROKER_MAX_DOMAINS: usize = 256;
pub const CRAWLER_BROKER_MAX_LANES_PER_NODE: usize = 64;
pub const CRAWLER_BROKER_MAX_LANE_CAPACITY: usize = 65_536;
pub const CRAWLER_BROKER_DEFAULT_LANE_CAPACITY: usize = 256;

#[derive(Debug, Clone)]
pub struct CrawlerBrokerDomainConfig {
    pub domain: String,
    /// A separate bounded set of lanes is allocated for every discovered node.
    pub lanes_per_node: usize,
}

#[derive(Debug, Clone)]
pub struct CrawlerBrokerConfig {
    pub domains: Vec<CrawlerBrokerDomainConfig>,
    pub lane_capacity: usize,
}

impl Default for CrawlerBrokerConfig {
    fn default() -> Self {
        Self {
            domains: Vec::new(),
            lane_capacity: CRAWLER_BROKER_DEFAULT_LANE_CAPACITY,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrawlerBrokerReceipt {
    pub numa_node: u32,
    pub lane: usize,
    pub sequence: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrawlerBrokerError {
    InvalidConfig(&'static str),
    UnknownDomain,
    UnknownLane,
    QueueFull,
    QueueClosed,
    SequenceExhausted,
}

struct Lane<T> {
    node_id: u32,
    queue: BoundedMpmc<Arc<T>>,
    next_sequence: AtomicU64,
    dropped: AtomicU64,
}

struct DomainLanes<T> {
    lanes: Vec<Lane<T>>,
    lanes_per_node: usize,
}

struct BrokerInner<T> {
    domains: HashMap<String, DomainLanes<T>>,
    node_ids: Vec<u32>,
}

/// Cloneable handle to a fixed-topology, per-domain crawler broker.
///
/// Callers retain ownership of the original payload. A successful publish
/// transfers only an Arc reference into the queue; consumers receive that
/// same allocation. Configure one broker at process startup and do not mutate
/// its domain/lane topology while crawling.
pub struct CrawlerBroker<T> {
    inner: Arc<BrokerInner<T>>,
}

impl<T> Clone for CrawlerBroker<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> CrawlerBroker<T> {
    pub fn new(
        config: CrawlerBrokerConfig,
        topology: &NumaTopology,
    ) -> Result<Self, CrawlerBrokerError> {
        if config.domains.is_empty() || config.domains.len() > CRAWLER_BROKER_MAX_DOMAINS {
            return Err(CrawlerBrokerError::InvalidConfig("domain count must be 1..=256"));
        }
        if config.lane_capacity == 0 || config.lane_capacity > CRAWLER_BROKER_MAX_LANE_CAPACITY {
            return Err(CrawlerBrokerError::InvalidConfig("lane capacity must be 1..=65536"));
        }
        if topology.nodes.is_empty() {
            return Err(CrawlerBrokerError::InvalidConfig("NUMA topology has no nodes"));
        }
        let mut domains = HashMap::with_capacity(config.domains.len());
        for domain in config.domains {
            if domain.domain.is_empty()
                || domain.domain.len() > 128
                || !domain.domain.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
                })
            {
                return Err(CrawlerBrokerError::InvalidConfig("invalid domain identifier"));
            }
            if domain.lanes_per_node == 0
                || domain.lanes_per_node > CRAWLER_BROKER_MAX_LANES_PER_NODE
            {
                return Err(CrawlerBrokerError::InvalidConfig("lanes per node must be 1..=64"));
            }
            let lane_count = topology.nodes.len().checked_mul(domain.lanes_per_node)
                .ok_or(CrawlerBrokerError::InvalidConfig("lane count overflow"))?;
            let mut lanes = Vec::with_capacity(lane_count);
            for node in &topology.nodes {
                for _ in 0..domain.lanes_per_node {
                    lanes.push(Lane {
                        node_id: node.id,
                        queue: BoundedMpmc::new(config.lane_capacity)
                            .map_err(|_| CrawlerBrokerError::InvalidConfig("invalid queue capacity"))?,
                        next_sequence: AtomicU64::new(0),
                        dropped: AtomicU64::new(0),
                    });
                }
            }
            if domains.insert(domain.domain, DomainLanes {
                lanes,
                lanes_per_node: domain.lanes_per_node,
            }).is_some() {
                return Err(CrawlerBrokerError::InvalidConfig("duplicate domain"));
            }
        }
        Ok(Self {
            inner: Arc::new(BrokerInner {
                domains,
                node_ids: topology.nodes.iter().map(|node| node.id).collect(),
            }),
        })
    }

    /// Non-blocking hot-path publication. The affinity key is hashed to a
    /// stable NUMA node and lane; no DNS, policy lookup, allocation of payload
    /// bytes, serialization, or network operation occurs here.
    pub fn try_publish(
        &self,
        domain: &str,
        affinity_key: &str,
        payload: Arc<T>,
    ) -> Result<CrawlerBrokerReceipt, CrawlerBrokerError> {
        let lanes = self.inner.domains.get(domain)
            .ok_or(CrawlerBrokerError::UnknownDomain)?;
        if affinity_key.is_empty() || affinity_key.len() > 1024 {
            return Err(CrawlerBrokerError::InvalidConfig("affinity key must be 1..=1024 bytes"));
        }
        let hash = stable_hash(affinity_key.as_bytes());
        let node_index = (hash as usize) % self.inner.node_ids.len();
        let node_id = self.inner.node_ids[node_index];
        let lane_index = (hash.rotate_left(17) as usize) % lanes.lanes_per_node;
        let flat_index = node_index * lanes.lanes_per_node + lane_index;
        let lane = &lanes.lanes[flat_index];
        let sequence = lane.next_sequence.fetch_add(1, Ordering::Relaxed);
        if sequence == u64::MAX {
            lane.next_sequence.store(u64::MAX, Ordering::Relaxed);
            return Err(CrawlerBrokerError::SequenceExhausted);
        }
        match lane.queue.try_send(payload) {
            Ok(()) => Ok(CrawlerBrokerReceipt {
                numa_node: node_id,
                lane: lane_index,
                sequence,
            }),
            Err(SendError::Full(_)) => {
                lane.dropped.fetch_add(1, Ordering::Relaxed);
                Err(CrawlerBrokerError::QueueFull)
            }
            Err(SendError::Closed(_)) => Err(CrawlerBrokerError::QueueClosed),
        }
    }

    /// Consume one payload from a specific domain/node/lane without copying it.
    pub fn try_recv(&self, domain: &str, node_id: u32, lane_index: usize) -> Result<Option<Arc<T>>, CrawlerBrokerError> {
        let lanes = self.inner.domains.get(domain)
            .ok_or(CrawlerBrokerError::UnknownDomain)?;
        let node_index = self.inner.node_ids.iter().position(|id| *id == node_id)
            .ok_or(CrawlerBrokerError::UnknownLane)?;
        if lane_index >= lanes.lanes_per_node {
            return Err(CrawlerBrokerError::UnknownLane);
        }
        Ok(lanes.lanes[node_index * lanes.lanes_per_node + lane_index].queue.try_recv())
    }

    pub fn queue_depth(&self, domain: &str, node_id: u32, lane_index: usize) -> Result<usize, CrawlerBrokerError> {
        let lanes = self.inner.domains.get(domain)
            .ok_or(CrawlerBrokerError::UnknownDomain)?;
        let node_index = self.inner.node_ids.iter().position(|id| *id == node_id)
            .ok_or(CrawlerBrokerError::UnknownLane)?;
        if lane_index >= lanes.lanes_per_node {
            return Err(CrawlerBrokerError::UnknownLane);
        }
        Ok(lanes.lanes[node_index * lanes.lanes_per_node + lane_index].queue.len())
    }

    pub fn dropped_count(&self, domain: &str, node_id: u32, lane_index: usize) -> Result<u64, CrawlerBrokerError> {
        let lanes = self.inner.domains.get(domain)
            .ok_or(CrawlerBrokerError::UnknownDomain)?;
        let node_index = self.inner.node_ids.iter().position(|id| *id == node_id)
            .ok_or(CrawlerBrokerError::UnknownLane)?;
        if lane_index >= lanes.lanes_per_node {
            return Err(CrawlerBrokerError::UnknownLane);
        }
        Ok(lanes.lanes[node_index * lanes.lanes_per_node + lane_index].dropped.load(Ordering::Relaxed))
    }

    pub fn close(&self) {
        for domain in self.inner.domains.values() {
            for lane in &domain.lanes {
                lane.queue.close();
            }
        }
    }
}

fn stable_hash(bytes: &[u8]) -> u64 {
    // FNV-1a is deterministic routing, not an authentication primitive.
    let mut hash = 0xcbf29ce484222325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::numa::{NumaNode, TopologySource};

    fn topology() -> NumaTopology {
        NumaTopology {
            nodes: vec![
                NumaNode { id: 0, cpus: vec![0, 1], memory_bytes: None },
                NumaNode { id: 1, cpus: vec![2, 3], memory_bytes: None },
            ],
            source: TopologySource::LinuxSysfs,
            numa_enabled: true,
        }
    }

    fn broker(capacity: usize) -> CrawlerBroker<Vec<u8>> {
        CrawlerBroker::new(CrawlerBrokerConfig {
            domains: vec![
                CrawlerBrokerDomainConfig { domain: "tenant-a".into(), lanes_per_node: 1 },
                CrawlerBrokerDomainConfig { domain: "tenant-b".into(), lanes_per_node: 1 },
            ],
            lane_capacity: capacity,
        }, &topology()).unwrap()
    }

    #[test]
    fn publishes_and_receives_same_payload_allocation() {
        let broker = broker(2);
        let payload = Arc::new(vec![1, 2, 3, 4]);
        let receipt = broker.try_publish("tenant-a", "stream-1", Arc::clone(&payload)).unwrap();
        let received = broker.try_recv("tenant-a", receipt.numa_node, receipt.lane).unwrap().unwrap();
        assert!(Arc::ptr_eq(&payload, &received));
        assert_eq!(&*received, &[1, 2, 3, 4]);
    }

    #[test]
    fn tenant_queues_are_isolated_and_bounded() {
        let broker = broker(1);
        let payload = Arc::new(vec![9u8]);
        let receipt = broker.try_publish("tenant-a", "same-stream", Arc::clone(&payload)).unwrap();
        assert_eq!(broker.try_publish("tenant-a", "same-stream", Arc::clone(&payload)), Err(CrawlerBrokerError::QueueFull));
        assert_eq!(broker.dropped_count("tenant-a", receipt.numa_node, receipt.lane).unwrap(), 1);
        assert_eq!(broker.queue_depth("tenant-b", receipt.numa_node, receipt.lane).unwrap(), 0);
        assert_eq!(broker.try_recv("tenant-a", receipt.numa_node, receipt.lane).unwrap().unwrap().as_ref(), &[9]);
    }

    #[test]
    fn rejects_unknown_domains_and_invalid_topology() {
        let broker = broker(1);
        assert_eq!(broker.try_publish("tenant-c", "stream", Arc::new(vec![])), Err(CrawlerBrokerError::UnknownDomain));
        let empty = NumaTopology { nodes: vec![], source: TopologySource::PortableFallback, numa_enabled: false };
        assert!(CrawlerBroker::<u8>::new(CrawlerBrokerConfig {
            domains: vec![CrawlerBrokerDomainConfig { domain: "tenant-a".into(), lanes_per_node: 1 }],
            lane_capacity: 1,
        }, &empty).is_err());
    }
}
