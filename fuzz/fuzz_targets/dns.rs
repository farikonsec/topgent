//! A DNS question read from a captured payload: attacker-shaped bytes inside
//! the privileged helper. The name must stay inside the protocol's bounds and
//! the character set the report can show.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    use topgent_collect::capture::dns::{MAX_NAME, question};

    if let Some(q) = question(data) {
        assert!(!q.name.is_empty() && q.name.len() <= MAX_NAME);
        assert!(
            q.name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.?".contains(&b))
        );
    }
});
