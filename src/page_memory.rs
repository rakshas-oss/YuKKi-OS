//! Bounded crawler page buffers with native page-placement evidence.
//!
//! Small documents remain on Vec. Large documents are promoted to a
//! page-aligned native mapping on Windows/macOS; unknown-length responses are
//! promoted only when they cross the threshold. Verification runs once after
//! the body is complete, never on the per-chunk append path.

use std::ops::Deref;

pub const PAGE_ARENA_PROMOTION_THRESHOLD: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PageMemoryEvidence {
    /// The body stayed in the ordinary allocator or native mapping was unavailable.
    PortableBuffer,
    /// The OS confirmed that every touched page was resident at verification time.
    ResidentSnapshot { pages: usize, page_size: usize },
    /// Windows confirmed that every touched page belonged to the requested NUMA node.
    NodeVerified {
        node_id: u32,
        pages: usize,
        page_size: usize,
    },
    /// The platform could not establish a complete residency/placement snapshot.
    Unverified,
}

enum Storage {
    Vec(Vec<u8>),
    #[cfg(target_os = "windows")]
    Windows(Mapping),
    #[cfg(target_os = "macos")]
    MacOs(Mapping),
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
struct Mapping {
    pointer: std::ptr::NonNull<u8>,
    #[allow(dead_code)]
    allocation_len: usize,
    page_size: usize,
}

#[cfg(target_os = "windows")]
impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: this is the base pointer returned by VirtualAlloc.
        unsafe {
            let _ = windows::virtual_free(self.pointer.as_ptr());
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: this pointer and length are the region returned by mmap.
        unsafe {
            let _ = libc::munmap(self.pointer.as_ptr().cast(), self.allocation_len);
        }
    }
}

/// A bounded page body. The mapping remains alive until extraction and any
/// explicitly requested processor have finished borrowing the bytes.
pub struct PageBuffer {
    storage: Storage,
    len: usize,
    capacity: usize,
    #[allow(dead_code)]
    preferred_node: Option<u32>,
    evidence: PageMemoryEvidence,
}

impl PageBuffer {
    pub fn new(
        max_capacity: usize,
        expected_len: Option<usize>,
        preferred_node: Option<u32>,
    ) -> Result<Self, PageBufferError> {
        if max_capacity == 0 || expected_len.is_some_and(|length| length > max_capacity) {
            return Err(PageBufferError::InvalidCapacity);
        }
        let mut buffer = Self {
            storage: Storage::Vec(Vec::new()),
            len: 0,
            capacity: max_capacity,
            preferred_node,
            evidence: PageMemoryEvidence::PortableBuffer,
        };
        if expected_len.is_some_and(|length| length >= PAGE_ARENA_PROMOTION_THRESHOLD) {
            buffer.promote();
        }
        Ok(buffer)
    }

    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn as_slice(&self) -> &[u8] {
        match &self.storage {
            Storage::Vec(bytes) => bytes.as_slice(),
            #[cfg(target_os = "windows")]
            Storage::Windows(mapping) => {
                // SAFETY: append() initialized [0..len] and the mapping is owned by self.
                unsafe { std::slice::from_raw_parts(mapping.pointer.as_ptr(), self.len) }
            }
            #[cfg(target_os = "macos")]
            Storage::MacOs(mapping) => {
                // SAFETY: append() initialized [0..len] and the mapping is owned by self.
                unsafe { std::slice::from_raw_parts(mapping.pointer.as_ptr(), self.len) }
            }
        }
    }

    /// Append a network chunk without exceeding the configured byte ceiling.
    pub fn append(&mut self, bytes: &[u8]) -> Result<(), PageBufferError> {
        let next_len = self
            .len
            .checked_add(bytes.len())
            .filter(|next| *next <= self.capacity)
            .ok_or(PageBufferError::CapacityExceeded)?;
        if matches!(&self.storage, Storage::Vec(_)) && next_len >= PAGE_ARENA_PROMOTION_THRESHOLD {
            self.promote();
        }
        match &mut self.storage {
            Storage::Vec(buffer) => {
                buffer
                    .try_reserve(bytes.len())
                    .map_err(|_| PageBufferError::AllocationFailed)?;
                buffer.extend_from_slice(bytes);
            }
            #[cfg(target_os = "windows")]
            Storage::Windows(mapping) => {
                // SAFETY: next_len is bounded by the mapping and the regions do not overlap.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        bytes.as_ptr(),
                        mapping.pointer.as_ptr().add(self.len),
                        bytes.len(),
                    );
                }
            }
            #[cfg(target_os = "macos")]
            Storage::MacOs(mapping) => {
                // SAFETY: next_len is bounded by the mapping and the regions do not overlap.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        bytes.as_ptr(),
                        mapping.pointer.as_ptr().add(self.len),
                        bytes.len(),
                    );
                }
            }
        }
        self.len = next_len;
        Ok(())
    }

    /// Capture one point-in-time verification snapshot after the final write.
    pub fn verify_residency(&mut self) {
        if self.len == 0 {
            self.evidence = PageMemoryEvidence::Unverified;
            return;
        }
        match &self.storage {
            Storage::Vec(_) => self.evidence = PageMemoryEvidence::PortableBuffer,
            #[cfg(target_os = "windows")]
            Storage::Windows(mapping) => {
                self.evidence = windows::verify(
                    mapping.pointer.as_ptr(),
                    self.len,
                    mapping.page_size,
                    self.preferred_node,
                );
            }
            #[cfg(target_os = "macos")]
            Storage::MacOs(mapping) => {
                self.evidence =
                    macos::verify(mapping.pointer.as_ptr(), self.len, mapping.page_size);
            }
        }
    }

    pub fn evidence(&self) -> PageMemoryEvidence {
        self.evidence
    }

    fn promote(&mut self) {
        #[cfg(target_os = "windows")]
        if let Some(mapping) = windows::allocate(self.capacity, self.preferred_node) {
            if let Storage::Vec(bytes) = &self.storage {
                // SAFETY: mapping is capacity-sized and the vector contains len initialized bytes.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        bytes.as_ptr(),
                        mapping.pointer.as_ptr(),
                        self.len,
                    );
                }
            }
            self.storage = Storage::Windows(mapping);
            self.evidence = PageMemoryEvidence::Unverified;
        }
        #[cfg(target_os = "macos")]
        if let Some(mapping) = macos::allocate(self.capacity) {
            if let Storage::Vec(bytes) = &self.storage {
                // SAFETY: mapping is capacity-sized and the vector contains len initialized bytes.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        bytes.as_ptr(),
                        mapping.pointer.as_ptr(),
                        self.len,
                    );
                }
            }
            self.storage = Storage::MacOs(mapping);
            self.evidence = PageMemoryEvidence::Unverified;
        }
    }
}

impl Deref for PageBuffer {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl From<Vec<u8>> for PageBuffer {
    fn from(bytes: Vec<u8>) -> Self {
        let len = bytes.len();
        let capacity = bytes.capacity().max(len);
        Self {
            storage: Storage::Vec(bytes),
            len,
            capacity,
            preferred_node: None,
            evidence: PageMemoryEvidence::PortableBuffer,
        }
    }
}

// SAFETY: the buffer uniquely owns its mapping and moves its ownership intact.
unsafe impl Send for PageBuffer {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageBufferError {
    InvalidCapacity,
    CapacityExceeded,
    AllocationFailed,
}

impl std::fmt::Display for PageBufferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCapacity => f.write_str("invalid page-buffer capacity"),
            Self::CapacityExceeded => f.write_str("page-buffer byte ceiling exceeded"),
            Self::AllocationFailed => f.write_str("page-buffer allocation failed"),
        }
    }
}
impl std::error::Error for PageBufferError {}

#[cfg(target_os = "windows")]
mod windows {
    use super::{Mapping, PageMemoryEvidence};
    use std::ffi::c_void;

    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_READWRITE: u32 = 0x04;

    #[repr(C)]
    #[allow(dead_code)]
    struct SystemInfo {
        processor_architecture: u16,
        reserved: u16,
        page_size: u32,
        minimum_application_address: *mut c_void,
        maximum_application_address: *mut c_void,
        active_processor_mask: usize,
        number_of_processors: u32,
        processor_type: u32,
        allocation_granularity: u32,
        processor_level: u16,
        processor_revision: u16,
    }

    #[repr(C)]
    struct WorkingSetExInformation {
        virtual_address: *mut c_void,
        virtual_attributes: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemInfo(info: *mut SystemInfo);
        fn GetCurrentProcess() -> *mut c_void;
        fn VirtualAlloc(
            address: *mut c_void,
            size: usize,
            allocation_type: u32,
            protect: u32,
        ) -> *mut c_void;
        fn VirtualAllocExNuma(
            process: *mut c_void,
            address: *mut c_void,
            size: usize,
            allocation_type: u32,
            protect: u32,
            preferred_node: u32,
        ) -> *mut c_void;
        fn VirtualFree(address: *mut c_void, size: usize, free_type: u32) -> i32;
    }

    #[link(name = "psapi")]
    unsafe extern "system" {
        fn QueryWorkingSetEx(process: *mut c_void, information: *mut c_void, size: u32) -> i32;
    }

    pub(super) fn page_size() -> Option<usize> {
        let mut info = std::mem::MaybeUninit::<SystemInfo>::zeroed();
        // SAFETY: GetSystemInfo initializes the SYSTEM_INFO output.
        unsafe {
            GetSystemInfo(info.as_mut_ptr());
            let size = info.assume_init().page_size as usize;
            (size != 0).then_some(size)
        }
    }

    pub(super) fn allocate(capacity: usize, preferred_node: Option<u32>) -> Option<Mapping> {
        let page_size = page_size()?;
        let allocation_len = round_up(capacity, page_size)?;
        let process = unsafe { GetCurrentProcess() };
        let flags = MEM_RESERVE | MEM_COMMIT;
        let mut pointer = std::ptr::null_mut();
        if let Some(node) = preferred_node.filter(|node| *node <= 63) {
            // SAFETY: the request is bounded and the returned region is privately owned.
            pointer = unsafe {
                VirtualAllocExNuma(
                    process,
                    std::ptr::null_mut(),
                    allocation_len,
                    flags,
                    PAGE_READWRITE,
                    node,
                )
            };
        }
        if pointer.is_null() {
            // Fall back to ordinary virtual memory; verification still checks actual pages.
            // SAFETY: the request is bounded and the returned region is privately owned.
            pointer = unsafe {
                VirtualAlloc(std::ptr::null_mut(), allocation_len, flags, PAGE_READWRITE)
            };
        }
        let pointer = std::ptr::NonNull::new(pointer.cast::<u8>())?;
        Some(Mapping {
            pointer,
            allocation_len,
            page_size,
        })
    }

    pub(super) fn verify(
        pointer: *mut u8,
        len: usize,
        page_size: usize,
        preferred_node: Option<u32>,
    ) -> PageMemoryEvidence {
        let pages = len.div_ceil(page_size);
        if pages == 0 {
            return PageMemoryEvidence::Unverified;
        }
        let mut information = Vec::with_capacity(pages);
        for page in 0..pages {
            // SAFETY: page address lies within the mapping that backs [pointer, pointer + len).
            let address = unsafe { pointer.add(page * page_size) };
            information.push(WorkingSetExInformation {
                virtual_address: address.cast(),
                virtual_attributes: 0,
            });
        }
        let byte_count = match u32::try_from(
            information
                .len()
                .saturating_mul(std::mem::size_of::<WorkingSetExInformation>()),
        ) {
            Ok(size) => size,
            Err(_) => return PageMemoryEvidence::Unverified,
        };
        // SAFETY: information is a writable array of the documented PSAPI structure.
        let queried = unsafe {
            QueryWorkingSetEx(
                GetCurrentProcess(),
                information.as_mut_ptr().cast(),
                byte_count,
            )
        };
        if queried == 0 {
            return PageMemoryEvidence::Unverified;
        }

        let observed_nodes = information
            .iter()
            .map(|entry| {
                let flags = entry.virtual_attributes;
                // PSAPI_WORKING_SET_EX_BLOCK.Valid is bit 0; Node is bits 16..21.
                (flags & 1 != 0).then_some(((flags >> 16) & 0x3f) as u32)
            })
            .collect::<Vec<_>>();
        super::classify_windows_pages(preferred_node, &observed_nodes, page_size)
    }

    pub(super) unsafe fn virtual_free(pointer: *mut u8) -> i32 {
        // SAFETY: pointer is the base address returned by VirtualAlloc.
        unsafe { VirtualFree(pointer.cast(), 0, MEM_RELEASE) }
    }

    fn round_up(value: usize, alignment: usize) -> Option<usize> {
        value
            .checked_add(alignment - 1)
            .map(|aligned| aligned / alignment * alignment)
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::{Mapping, PageMemoryEvidence};
    use std::{ffi::c_void, os::raw::c_char};

    pub(super) fn allocate(capacity: usize) -> Option<Mapping> {
        let page_size = page_size()?;
        let allocation_len = round_up(capacity, page_size)?;
        // SAFETY: anonymous private mapping; ownership transfers to Mapping.
        let address = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                allocation_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if address == libc::MAP_FAILED {
            return None;
        }
        let pointer = std::ptr::NonNull::new(address.cast::<u8>())?;
        Some(Mapping {
            pointer,
            allocation_len,
            page_size,
        })
    }

    pub(super) fn verify(pointer: *mut u8, len: usize, page_size: usize) -> PageMemoryEvidence {
        let pages = len.saturating_add(page_size - 1) / page_size;
        if pages == 0 {
            return PageMemoryEvidence::Unverified;
        }
        let mut residency = vec![0 as c_char; pages];
        // Darwin declares mincore's output vector as char*, one byte per page.
        let result = unsafe {
            libc::mincore(
                pointer.cast::<c_void>(),
                pages.saturating_mul(page_size),
                residency.as_mut_ptr(),
            )
        };
        if result != 0 || residency.iter().any(|entry| (*entry as u8 & 1) == 0) {
            return PageMemoryEvidence::Unverified;
        }
        PageMemoryEvidence::ResidentSnapshot { pages, page_size }
    }

    fn page_size() -> Option<usize> {
        // SAFETY: sysconf has no pointer arguments; non-positive means failure.
        let value = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(value).ok().filter(|size| *size != 0)
    }

    fn round_up(value: usize, alignment: usize) -> Option<usize> {
        value
            .checked_add(alignment - 1)
            .map(|aligned| aligned / alignment * alignment)
    }
}

#[cfg(any(target_os = "windows", test))]
fn classify_windows_pages(
    preferred_node: Option<u32>,
    observed_nodes: &[Option<u32>],
    page_size: usize,
) -> PageMemoryEvidence {
    if observed_nodes.is_empty() || observed_nodes.iter().any(Option::is_none) {
        return PageMemoryEvidence::Unverified;
    }
    let pages = observed_nodes.len();
    let first = observed_nodes[0].expect("checked above");
    let all_same = observed_nodes.iter().all(|node| *node == Some(first));
    if let Some(requested) = preferred_node {
        if all_same && requested == first {
            return PageMemoryEvidence::NodeVerified {
                node_id: requested,
                pages,
                page_size,
            };
        }
    }
    PageMemoryEvidence::ResidentSnapshot { pages, page_size }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_buffer_preserves_exact_bytes_and_enforces_the_ceiling() {
        let mut buffer =
            PageBuffer::new(PAGE_ARENA_PROMOTION_THRESHOLD * 2, None, Some(0)).unwrap();
        let first = vec![0x31; PAGE_ARENA_PROMOTION_THRESHOLD / 2];
        let second = vec![0xa7; PAGE_ARENA_PROMOTION_THRESHOLD / 2];
        buffer.append(&first).unwrap();
        buffer.append(&second).unwrap();
        buffer.verify_residency();
        assert_eq!(buffer.len(), PAGE_ARENA_PROMOTION_THRESHOLD);
        assert!(buffer.as_slice()[..first.len()]
            .iter()
            .all(|byte| *byte == 0x31));
        assert!(buffer.as_slice()[first.len()..]
            .iter()
            .all(|byte| *byte == 0xa7));
        assert_eq!(buffer.capacity(), PAGE_ARENA_PROMOTION_THRESHOLD * 2);
        assert!(matches!(
            buffer.append(&vec![0; PAGE_ARENA_PROMOTION_THRESHOLD + 1]),
            Err(PageBufferError::CapacityExceeded)
        ));
    }

    #[test]
    fn windows_verification_requires_every_page_to_be_valid_and_on_the_requested_node() {
        assert!(matches!(
            classify_windows_pages(Some(2), &[Some(2), Some(2)], 4096),
            PageMemoryEvidence::NodeVerified {
                node_id: 2,
                pages: 2,
                page_size: 4096
            }
        ));
        assert!(matches!(
            classify_windows_pages(Some(2), &[Some(2), Some(3)], 4096),
            PageMemoryEvidence::ResidentSnapshot {
                pages: 2,
                page_size: 4096
            }
        ));
        assert!(matches!(
            classify_windows_pages(Some(2), &[Some(3)], 4096),
            PageMemoryEvidence::ResidentSnapshot { .. }
        ));
        assert_eq!(
            classify_windows_pages(Some(2), &[Some(2), None], 4096),
            PageMemoryEvidence::Unverified
        );
    }

    #[test]
    fn known_large_body_is_bounded_before_mapping() {
        assert!(PageBuffer::new(1024, Some(2048), None).is_err());
        assert!(PageBuffer::new(0, None, None).is_err());
        assert!(PageBuffer::new(4096, Some(2048), None).is_ok());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_verification_never_claims_a_node_without_matching_every_page() {
        let node = crate::numa::NumaTopology::discover()
            .ok()
            .and_then(|topology| topology.nodes.first().map(|node| node.id))
            .unwrap_or(0);
        let mut buffer = PageBuffer::new(
            PAGE_ARENA_PROMOTION_THRESHOLD * 2,
            Some(PAGE_ARENA_PROMOTION_THRESHOLD * 2),
            Some(node),
        )
        .unwrap();
        buffer
            .append(&vec![0x5a; PAGE_ARENA_PROMOTION_THRESHOLD * 2])
            .unwrap();
        buffer.verify_residency();
        if let PageMemoryEvidence::NodeVerified { node_id, .. } = buffer.evidence() {
            assert_eq!(node_id, node);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_verification_reports_residency_not_numa_placement() {
        let mut buffer = PageBuffer::new(
            PAGE_ARENA_PROMOTION_THRESHOLD * 2,
            Some(PAGE_ARENA_PROMOTION_THRESHOLD * 2),
            Some(0),
        )
        .unwrap();
        buffer
            .append(&vec![0x5a; PAGE_ARENA_PROMOTION_THRESHOLD * 2])
            .unwrap();
        buffer.verify_residency();
        assert!(!matches!(
            buffer.evidence(),
            PageMemoryEvidence::NodeVerified { .. }
        ));
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    #[test]
    fn other_targets_keep_the_portable_vec_path() {
        let mut buffer = PageBuffer::new(PAGE_ARENA_PROMOTION_THRESHOLD * 2, None, None).unwrap();
        buffer.append(b"small document").unwrap();
        buffer.verify_residency();
        assert_eq!(buffer.evidence(), PageMemoryEvidence::PortableBuffer);
    }
}
