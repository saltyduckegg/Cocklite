use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

const CURRENT: [&str; 2] = ["gpt-6.3-astra", "gpt-6.2-sol"];
const FALLBACK: [&str; 8] = [
    "gpt-6.2-astra",
    "gpt-6.1-terra",
    "gpt-6.1-sol",
    "gpt-6-astra",
    "gpt-6-sol",
    "gpt-6-luna",
    "gpt-5.6-sol",
    "gpt-5.6-terra",
];
const LEGACY: [&str; 4] = [
    "gpt-5.4",
    "gpt-5.3-codex",
    "gpt-5.2-codex",
    "gpt-5.1-codex-max",
];

#[derive(Serialize, Deserialize, Clone)]
pub struct Policy {
    pub models: BTreeMap<String, String>,
    pub affinity_ms: u64,
}
impl Default for Policy {
    fn default() -> Self {
        Self::from_catalog(&Value::Null, vec![])
    }
}
fn valid(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}
fn compatible(s: &str) -> bool {
    valid(s)
        && (s.starts_with("gpt-")
            || s.starts_with("codex-")
            || s.starts_with("o3")
            || s.starts_with("o4"))
        && !s.contains("image")
        && !s.contains("audio")
}
impl Policy {
    /// Resolve a client-visible model id to the target allowed by the exported
    /// Cockpit catalog.  The API must not let callers smuggle an arbitrary
    /// upstream model through an OpenAI-compatible request.
    pub fn resolve(&self, id: &str) -> Option<String> {
        self.models.get(id).cloned()
    }

    pub fn read(root: &Path, settings: &Value) -> Result<Self> {
        let mut ids = Vec::new();
        let mut catalog_found = false;
        for name in [
            "codex-client-models.cache.json",
            "cockpit-model-catalog.json",
            "models_cache.json",
            "codex_client_models.json",
        ] {
            let path = root.join(name);
            if !path.try_exists()? {
                continue;
            }
            catalog_found = true;
            ensure!(fs::metadata(&path)?.len() <= 8 << 20);
            let Ok(doc) = serde_json::from_slice::<Value>(&fs::read(path)?) else {
                continue;
            };
            for m in doc["models"].as_array().into_iter().flatten() {
                if m["supported_in_api"] == false || m["visibility"] == "hide" {
                    continue;
                }
                if let Some(s) = m["slug"]
                    .as_str()
                    .or_else(|| m["id"].as_str())
                    .filter(|s| compatible(s))
                {
                    ids.push(s.to_string());
                }
            }
            if !ids.is_empty() {
                break;
            }
        }
        // A discovered catalog is an explicit export roster.  It is authoritative:
        // never make models visible merely because they are in the built-in list.
        if catalog_found {
            Ok(Self::from_catalog_without_fallback(settings, ids))
        } else {
            Ok(Self::from_catalog(settings, ids))
        }
    }
    fn from_catalog(c: &Value, mut ids: Vec<String>) -> Self {
        if ids.is_empty() {
            ids.extend(FALLBACK.map(String::from));
        }
        ids.extend(CURRENT.into_iter().chain(LEGACY).map(String::from));
        let mut models: BTreeMap<_, _> = ids.into_iter().map(|s| (s.clone(), s)).collect();
        for item in c["modelAliases"].as_array().into_iter().flatten() {
            if let (Some(alias), Some(source)) =
                (item["alias"].as_str(), item["sourceModel"].as_str())
                && valid(alias)
                && compatible(source)
            {
                models.entry(alias.into()).or_insert_with(|| source.into());
            }
        }
        let excluded = c["excludedModels"].as_array();
        models.retain(|id, target| {
            !excluded.is_some_and(|xs| xs.iter().any(|v| v == id || v == target.as_str()))
        });
        let affinity_ms = if c["sessionAffinity"] == false {
            0
        } else {
            c["sessionAffinityTtlMs"].as_u64().unwrap_or(3600000)
        };
        Self {
            models,
            affinity_ms,
        }
    }

    fn from_catalog_without_fallback(c: &Value, ids: Vec<String>) -> Self {
        let mut models: BTreeMap<_, _> = ids.into_iter().map(|s| (s.clone(), s)).collect();
        for item in c["modelAliases"].as_array().into_iter().flatten() {
            if let (Some(alias), Some(source)) =
                (item["alias"].as_str(), item["sourceModel"].as_str())
                && valid(alias)
                && compatible(source)
            {
                models.entry(alias.into()).or_insert_with(|| source.into());
            }
        }
        let excluded = c["excludedModels"].as_array();
        models.retain(|id, target| {
            !excluded.is_some_and(|xs| xs.iter().any(|v| v == id || v == target.as_str()))
        });
        let affinity_ms = if c["sessionAffinity"] == false {
            0
        } else {
            c["sessionAffinityTtlMs"].as_u64().unwrap_or(3600000)
        };
        Self {
            models,
            affinity_ms,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct Limits {
    pub max: usize,
    pub paused: bool,
    pub floors: [u64; 2],
    pub excluded: BTreeSet<String>,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max: 4,
            paused: false,
            floors: [0, 0],
            excluded: BTreeSet::new(),
        }
    }
}
impl Limits {
    pub fn read(c: &Value, id: &str) -> Self {
        let max = c["accountConcurrencyLimits"][id]
            .as_u64()
            .or_else(|| c["maxAccountConcurrency"].as_u64())
            .unwrap_or(4)
            .min(64) as usize;
        let paused = c["pausedAccountIds"]
            .as_array()
            .is_some_and(|xs| xs.iter().any(|v| v == id));
        let f = &c["accountQuotaFloors"][id];
        let floors = ["hourlyPercent", "weeklyPercent"]
            .map(|k| f[k].as_u64().or_else(|| f.as_u64()).unwrap_or(0).min(100));
        let excluded = c["accountModelRules"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| r["accountId"] == id)
            .flat_map(|r| r["excludedModels"].as_array().into_iter().flatten())
            .filter_map(Value::as_str)
            .map(String::from)
            .collect();
        Self {
            max,
            paused,
            floors,
            excluded,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Policy;
    use serde_json::json;

    #[test]
    fn resolves_only_exported_models() {
        let policy = Policy::default();
        assert_eq!(policy.resolve("gpt-5.4").as_deref(), Some("gpt-5.4"));
        assert!(policy.resolve("arbitrary-upstream-model").is_none());
    }

    #[test]
    fn explicit_catalog_is_authoritative() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("cockpit-model-catalog.json"),
            json!({"models": [{"slug": "gpt-explicit", "supported_in_api": true}]}).to_string(),
        )
        .unwrap();
        let policy = Policy::read(root.path(), &json!({})).unwrap();
        assert_eq!(policy.models.keys().collect::<Vec<_>>(), [&"gpt-explicit"]);
        assert_eq!(
            policy.resolve("gpt-explicit").as_deref(),
            Some("gpt-explicit")
        );
        assert!(policy.resolve("gpt-5.4").is_none());
    }

    #[test]
    fn present_empty_or_invalid_catalog_disables_fallback() {
        for document in [
            json!({"models": []}),
            json!({"models": [{"slug": "gpt-5.4", "supported_in_api": false}]}),
        ] {
            let root = tempfile::tempdir().unwrap();
            std::fs::write(
                root.path().join("cockpit-model-catalog.json"),
                document.to_string(),
            )
            .unwrap();
            let policy = Policy::read(root.path(), &json!({})).unwrap();
            assert!(policy.models.is_empty());
            assert!(policy.resolve("gpt-5.4").is_none());
        }
    }
}
