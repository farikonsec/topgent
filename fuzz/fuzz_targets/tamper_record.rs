//! Kernel guard records, read back from a ring buffer the kernel writes. A
//! record that decodes must name a known hook, say refused or not and
//! nothing else, and encode back to the same bytes.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    use topgent_ebpf_common::TamperRecord;

    if let Some(record) = TamperRecord::decode(data) {
        assert!(record.hook().is_some());
        assert!(record.refused <= 1);
        assert_eq!(&record.encode()[..], data);
    }
});
