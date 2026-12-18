//! Headless adapters for the pinned sources selected in build.rs.
#![allow(dead_code, unused_imports, clippy::all)]
pub mod models {
    include!(concat!(env!("OUT_DIR"), "/models.rs"));
}
pub mod crypto {
    include!(concat!(env!("OUT_DIR"), "/crypto.rs"));
    pub fn decode<T: DeserializeOwned>(root: &Path, raw: &str) -> Result<T, String> {
        let envelope = serde_json::from_str(raw).map_err(|_| "asset envelope")?;
        let cipher = Aes256Gcm::new(&read_key(&root.join(KEY_FILE))?.into());
        decrypt_envelope(&envelope, cipher)
    }
}
pub mod oauth {
    use super::models::CodexTokens;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    // Desktop diagnostics are not exported to the service journal.
    mod logger {
        pub fn log_info(_: &str) {}
        pub fn log_error(_: &str) {}
    }
    include!(concat!(env!("OUT_DIR"), "/oauth.rs"));
}
pub mod codex_proxy_network {
    include!(concat!(env!("OUT_DIR"), "/network.rs"));
}
pub mod binding {
    mod mihomo {
        include!(concat!(env!("OUT_DIR"), "/mihomo.rs"));
    }
    include!(concat!(env!("OUT_DIR"), "/binding.rs"));
}
pub mod codex_proxy_subscription_parser {
    pub mod native {
        use serde::{Deserialize, Serialize};
        use serde_json::{Value, json};
        use std::collections::BTreeMap;
        pub mod assets {
            use base64::{Engine, engine::general_purpose::STANDARD};
            use sha2::{Digest, Sha256};
            use std::{
                fs,
                io::Read,
                path::{Component, Path},
            };
            include!(concat!(env!("OUT_DIR"), "/assets.rs"));
        }
        include!(concat!(env!("OUT_DIR"), "/profile.rs"));
    }
}
pub mod catalog {
    use serde_json::{Map, Value};
    use std::collections::{HashMap, HashSet};
    include!(concat!(env!("OUT_DIR"), "/catalog.rs"));
    pub const EMBEDDED: &str = include_str!(concat!(env!("OUT_DIR"), "/embedded.json"));
    pub fn valid(v: &Value) -> bool {
        validate_catalog(v).is_ok()
    }
}
pub mod quota {
    use serde::{Deserialize, Serialize};
    include!(concat!(env!("OUT_DIR"), "/quota.rs"));
    #[derive(Default, Clone, Copy, Serialize)]
    pub struct Usage {
        pub remaining: [Option<i32>; 2],
        pub retry_at: u64,
    }
    pub fn parse(body: &[u8], floors: [u64; 2], now: u64) -> Result<Usage, String> {
        let usage: UsageResponse = serde_json::from_slice(body).map_err(|_| "invalid usage")?;
        let rate = usage.rate_limit.ok_or("missing rate limit")?;
        let mut state = Usage::default();
        let blocked = rate.limit_reached == Some(true) || rate.allowed == Some(false);
        let mut earliest = None;
        for (i, window) in [rate.primary_window, rate.secondary_window]
            .into_iter()
            .enumerate()
        {
            let Some(w) = window else { continue };
            let slot = if w.limit_window_seconds == Some(604800) {
                1
            } else {
                i
            };
            let reset = normalize_reset_time(&w)
                .and_then(|s| u64::try_from(s).ok())
                .filter(|s| *s > now)
                .unwrap_or(now + 300);
            earliest = Some(earliest.map_or(reset, |v: u64| v.min(reset)));
            if w.used_percent.is_none() && blocked {
                continue;
            }
            let left = normalize_remaining_percentage(&w)?;
            state.remaining[slot] = Some(left);
            if left as u64 <= floors[slot] {
                state.retry_at = state.retry_at.max(reset);
            }
        }
        if blocked && state.retry_at == 0 {
            state.retry_at = earliest.unwrap_or(now + 300);
        }
        Ok(state)
    }
}
