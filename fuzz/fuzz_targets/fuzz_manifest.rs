#![no_main]

use libfuzzer_sys::fuzz_target;
use maraca::manifest::{
    normalize_edition, normalize_seed_name, normalize_semver, validate, validate_publish_name,
    Manifest,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = normalize_seed_name(s);
        let _ = normalize_semver(s);
        let _ = normalize_edition(s);
        let _ = validate_publish_name(s);
        if let Ok(manifest) = Manifest::from_str(s) {
            let _ = validate(&manifest);
            if let Ok(roundtrip) = manifest.to_toml() {
                let _ = Manifest::from_str(&roundtrip);
            }
        }
    }
});
