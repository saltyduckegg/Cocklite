pub(crate) const KIND: &str = "mihomo-profile";
const ERROR: &str = "PROXY_ENGINE_CONFIG_INVALID";
const MAX_CONFIG: usize = 4 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
pub struct NativeProfile {
    #[serde(default)]
    pub snapshot_id: String,
    pub config: Value,
    pub files: BTreeMap<String, String>,
    #[serde(default)]
    pub resource_directory: String,
    #[serde(default)]
    pub rules_name: String,
    #[serde(default)]
    pub names: BTreeMap<String, String>,
    #[serde(default)]
    pub members: BTreeMap<String, Vec<String>>,
}

impl NativeProfile {
    pub fn validate(&self) -> Result<(), String> {
        if !self.config.is_object()
            || self.config.to_string().len() > MAX_CONFIG
            || self.files.len() > 512
            || self.files.iter().any(|(p, id)| {
                !assets::relative(p) || id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit())
            })
        {
            return Err(ERROR.into());
        }
        Ok(())
    }
    pub fn entry(&self) -> String {
        let mut name = "account-node".to_owned();
        while ["proxies", "proxy-groups"].iter().any(|key| {
            self.config[*key]
                .as_array()
                .is_some_and(|list| list.iter().any(|v| v["name"] == name))
        }) {
            name.push('_');
        }
        name
    }
}
pub fn envelope(
    profile: &NativeProfile,
    target: Value,
    selections: BTreeMap<String, String>,
) -> Value {
    if !profile.snapshot_id.is_empty() {
        return json!({"type":KIND,"tag":"account-node","profileId":profile.snapshot_id,"target":target,"selections":selections});
    }
    json!({"type":KIND, "tag":"account-node", "profile":profile,"target":target,"selections":selections})
}

pub fn valid_reference(value: &Value) -> bool {
    value["type"] == KIND
        && value["profileId"]
            .as_str()
            .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        && value["target"].is_object()
        && value["selections"].is_object()
}
pub fn from_outbound(
    value: &Value,
) -> Result<Option<(NativeProfile, Value, BTreeMap<String, String>)>, String> {
    let value = if let Some(items) = value.as_array() {
        if items.len() != 1 {
            return Ok(None);
        }
        &items[0]
    } else {
        value
    };
    if value["type"] != KIND {
        return Ok(None);
    }
    let profile: NativeProfile =
        serde_json::from_value(value["profile"].clone()).map_err(|_| ERROR)?;
    profile.validate()?;
    let target = value["target"].clone();
    if !target.is_object() {
        return Err(ERROR.into());
    }
    let selections = serde_json::from_value(value["selections"].clone()).map_err(|_| ERROR)?;
    Ok(Some((profile, target, selections)))
}
