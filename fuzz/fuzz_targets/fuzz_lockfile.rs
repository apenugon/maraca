#![no_main]

use libfuzzer_sys::fuzz_target;
use maraca::manifest::Lockfile;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(lock) = Lockfile::from_str(s) {
            if let Ok(roundtrip) = lock.to_toml() {
                let _ = Lockfile::from_str(&roundtrip);
            }
        }
    }
});
