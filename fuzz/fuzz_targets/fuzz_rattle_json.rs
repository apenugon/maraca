#![no_main]

use libfuzzer_sys::fuzz_target;
use maraca::manifest::{validate, Manifest};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(manifest) = Manifest::from_rattle_json(s, None) {
            let _ = validate(&manifest);
            let _ = manifest.to_toml();
        }
    }
});
