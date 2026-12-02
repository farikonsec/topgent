//! Kernel integrity views as the sensor relays them: module lists, ftrace's
//! hooked functions, a process's stat and command line, and the sensor's
//! line. Names that come out must be bounded and plain.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    use topgent_collect::integrity::{
        MAX_HOOKED, MAX_MODULES, MAX_NAME, from_line, is_kernel_thread, masquerade,
        parse_enabled_functions, parse_modules,
    };

    let text = String::from_utf8_lossy(data);
    let plain = |n: &String| n.len() <= MAX_NAME && n.bytes().all(|b| b.is_ascii_graphic());
    let modules = parse_modules(&text);
    assert!(modules.len() <= MAX_MODULES && modules.iter().all(plain));
    let (hooked, total) = parse_enabled_functions(&text);
    assert!(hooked.len() <= MAX_HOOKED && hooked.iter().all(plain));
    assert!(hooked.len() as u64 <= total);
    let _ = is_kernel_thread(&text);
    if let Some(m) = masquerade(1, data, &text, &text) {
        assert!(m.claimed.starts_with('[') && m.claimed.chars().count() <= 64);
    }
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data)
        && let Some(snapshot) = from_line(&value)
    {
        assert!(snapshot.modules.iter().flatten().all(plain));
    }
});
