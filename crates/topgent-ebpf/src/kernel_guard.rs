//! Loading the kernel guard: the probe's BPF-LSM programs that refuse kernel
//! module and eBPF program loads by agent runs
//! (docs/plans/kernel-tamper-defence.md).
//!
//! Needs BPF-LSM active (`bpf` in `/sys/kernel/security/lsm`), BTF, and the
//! privilege to load and attach LSM programs (`CAP_SYS_ADMIN` on
//! `topgent-guard`). Without any of them [`KernelGuard::start`] says which,
//! and nothing is attached.

use std::collections::BTreeSet;

use aya::{
    Btf, Ebpf, EbpfLoader,
    maps::{HashMap, MapData, RingBuf},
    programs::Lsm,
};
use topgent_ebpf_common::{
    ABSENT, GUARD_AGENTS_MAP, GUARD_ENFORCE, GUARD_EVENTS_MAP, GUARD_PROGRAMS, TamperRecord,
};

use crate::Unavailable;
use crate::linux::{btf_offsets, refused, take_map};

/// Where the kernel lists its active security modules.
const LSM_LIST: &str = "/sys/kernel/security/lsm";

/// Whether BPF-LSM is active on this kernel.
///
/// # Errors
///
/// [`Unavailable::Unsupported`] naming the kernel parameter when `bpf` is not
/// in the active list, or when the list cannot be read.
pub fn lsm_ready() -> Result<(), Unavailable> {
    let list = std::fs::read_to_string(LSM_LIST)
        .map_err(|e| Unavailable::Unsupported(format!("{LSM_LIST} could not be read ({e})")))?;
    if active_lsms_include_bpf(&list) {
        Ok(())
    } else {
        Err(Unavailable::Unsupported(format!(
            "BPF-LSM is not active (\"{}\"); add bpf to the lsm= kernel parameter",
            list.trim()
        )))
    }
}

/// Whether a comma-separated LSM list names `bpf`.
pub(crate) fn active_lsms_include_bpf(list: &str) -> bool {
    list.trim().split(',').any(|name| name.trim() == "bpf")
}

/// The attached kernel guard.
pub struct KernelGuard {
    ebpf: Ebpf,
    events: RingBuf<MapData>,
    agents: BTreeSet<u32>,
    malformed: u64,
}

impl std::fmt::Debug for KernelGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KernelGuard")
            .field("agents", &self.agents.len())
            .field("malformed", &self.malformed)
            .finish_non_exhaustive()
    }
}

impl KernelGuard {
    /// Loads and attaches the three LSM programs. `enforce` refuses; without
    /// it every decision is only reported.
    ///
    /// # Errors
    ///
    /// BPF-LSM is not active, this kernel's BTF lacks a field the walk reads,
    /// or the kernel refused a program.
    pub fn start(enforce: bool) -> Result<Self, Unavailable> {
        lsm_ready()?;
        let offsets = btf_offsets();
        for needed in ["TASK_REAL_PARENT_OFF", "TASK_TGID_OFF"] {
            if offsets
                .iter()
                .any(|(global, offset)| *global == needed && *offset == ABSENT)
            {
                return Err(Unavailable::Unsupported(format!(
                    "this kernel's BTF has no offset for {needed}"
                )));
            }
        }
        let mut loader = EbpfLoader::new();
        for (global, offset) in &offsets {
            loader.override_global(global, offset, true);
        }
        let mode = u32::from(enforce);
        loader.override_global(GUARD_ENFORCE, &mode, true);
        let object = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/topgent-probe"));
        let mut ebpf = loader.load(object).map_err(refused)?;
        let btf = Btf::from_sys_fs().map_err(refused)?;
        for (name, hook) in GUARD_PROGRAMS {
            let program: &mut Lsm = ebpf
                .program_mut(name)
                .ok_or_else(|| Unavailable::Mismatch(format!("no program {name}")))?
                .try_into()
                .map_err(refused)?;
            program.load(hook, &btf).map_err(refused)?;
            program.attach().map_err(refused)?;
        }
        let events = RingBuf::try_from(take_map(&mut ebpf, GUARD_EVENTS_MAP)?)
            .map_err(|e| Unavailable::Mismatch(format!("{GUARD_EVENTS_MAP}: {e}")))?;
        Ok(Self {
            ebpf,
            events,
            agents: BTreeSet::new(),
            malformed: 0,
        })
    }

    /// Makes `agents` the set of agent process ids, adding and removing only
    /// the difference.
    ///
    /// # Errors
    ///
    /// The map is missing or refused an update.
    pub fn set_agents(&mut self, agents: &[u32]) -> Result<(), Unavailable> {
        let wanted: BTreeSet<u32> = agents.iter().copied().filter(|pid| *pid > 1).collect();
        let mut map: HashMap<_, u32, u8> = HashMap::try_from(
            self.ebpf
                .map_mut(GUARD_AGENTS_MAP)
                .ok_or_else(|| Unavailable::Mismatch(format!("no map {GUARD_AGENTS_MAP}")))?,
        )
        .map_err(|e| Unavailable::Mismatch(format!("{GUARD_AGENTS_MAP}: {e}")))?;
        for gone in self.agents.difference(&wanted) {
            // Already absent is the same answer.
            let _ = map.remove(gone);
        }
        for new in wanted.difference(&self.agents) {
            map.insert(new, 1, 0).map_err(refused)?;
        }
        self.agents = wanted;
        Ok(())
    }

    /// Moves waiting decisions into `into`, returning how many.
    pub fn drain(&mut self, into: &mut Vec<TamperRecord>) -> usize {
        let before = into.len();
        while let Some(item) = self.events.next() {
            match TamperRecord::decode(&item) {
                Some(record) => into.push(record),
                None => self.malformed = self.malformed.saturating_add(1),
            }
        }
        into.len() - before
    }

    /// Records that were not one whole decision. Should stay zero.
    #[must_use]
    pub const fn malformed(&self) -> u64 {
        self.malformed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lsm_list_must_name_bpf_exactly() {
        assert!(active_lsms_include_bpf(
            "lockdown,capability,landlock,yama,apparmor,bpf,ima\n"
        ));
        assert!(active_lsms_include_bpf("bpf"));
        assert!(!active_lsms_include_bpf("lockdown,capability,apparmor"));
        assert!(!active_lsms_include_bpf("bpfx,xbpf"));
        assert!(!active_lsms_include_bpf(""));
    }
}
