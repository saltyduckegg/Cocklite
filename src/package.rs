use crate::policy::{Limits, Policy};
use crate::route::Route;
use crate::upstream::{binding, crypto};
use anyhow::{Context, Result, anyhow, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use crypto_box::{PublicKey, SecretKey};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, fs, io::Write, path::Path};

#[derive(Serialize, Deserialize, Clone)]
pub struct Member {
    #[serde(default)]
    pub limits: Limits,
    pub account: String,
    pub route: Route,
}
pub type Roster = BTreeMap<String, Member>;
#[derive(Serialize, Deserialize)]
pub struct Tokens {
    pub access_token: String,
    pub refresh_token: String,
    #[serde(default)]
    pub expires: u64,
}
#[derive(Serialize, Deserialize)]
pub struct Package {
    #[serde(default)]
    pub policy: Policy,
    pub incremental: bool,
    pub members: Roster,
    pub seeds: BTreeMap<String, Tokens>,
}

pub fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str()
        .filter(|s| !s.trim().is_empty())
        .context("missing field")
}
fn key(root: &Path, name: &str) -> Result<[u8; 32]> {
    STANDARD
        .decode(fs::read_to_string(root.join(name))?.trim())?
        .try_into()
        .map_err(|_| anyhow!("invalid key"))
}
pub fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.create_new(true).write(true).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}
pub fn init(root: &Path, server: bool) -> Result<()> {
    fs::create_dir_all(root)?;
    let seed = rand::random::<[u8; 32]>();
    let (name, public) = if server {
        for k in ["api.key", "admin.key"] {
            write(
                &root.join(k),
                URL_SAFE_NO_PAD
                    .encode(rand::random::<[u8; 32]>())
                    .as_bytes(),
            )?;
        }
        ("recipient", SecretKey::from(seed).public_key().to_bytes())
    } else {
        (
            "signer",
            SigningKey::from_bytes(&seed).verifying_key().to_bytes(),
        )
    };
    write(
        &root.join(format!("{name}.key")),
        STANDARD.encode(seed).as_bytes(),
    )?;
    write(
        &root.join(format!("{name}.pub")),
        STANDARD.encode(public).as_bytes(),
    )
}
const MAGIC: &[u8] = b"Cocklite/v1\0";
pub fn seal(root: &Path, p: &Package) -> Result<Vec<u8>> {
    let mut data = MAGIC.to_vec();
    data.extend(
        PublicKey::from(key(root, "recipient.pub")?)
            .seal(&mut OsRng, &serde_json::to_vec(p)?)
            .map_err(|_| anyhow!("encryption"))?,
    );
    let signature = SigningKey::from_bytes(&key(root, "signer.key")?).sign(&data);
    data.extend(signature.to_bytes());
    Ok(data)
}
pub fn open(root: &Path, bytes: &[u8]) -> Result<Package> {
    ensure!(bytes.starts_with(MAGIC) && bytes.len() > MAGIC.len() + 64 + 48);
    let (data, sig) = bytes.split_at(bytes.len() - 64);
    VerifyingKey::from_bytes(&key(root, "signer.pub")?)?
        .verify_strict(data, &Signature::from_slice(sig)?)?;
    let clear = SecretKey::from(key(root, "recipient.key")?)
        .unseal(&data[MAGIC.len()..])
        .map_err(|_| anyhow!("recipient mismatch"))?;
    Ok(serde_json::from_slice(&clear)?)
}

fn desktop<T: serde::de::DeserializeOwned>(root: &Path, file: &str) -> Result<T> {
    crypto::read_account_file_readonly(&root.join(file), &root.join(crypto::KEY_FILE))
        .map_err(anyhow::Error::msg)
}
pub fn asset(root: &Path, id: &str) -> Result<Vec<u8>> {
    crate::upstream::codex_proxy_subscription_parser::native::assets::get(root, id)
        .map_err(anyhow::Error::msg)
}
pub fn export(root: &Path, incremental: bool) -> Result<Package> {
    let collection: Value = desktop(root, "codex_local_access.json")?;
    let ids: Vec<String> = serde_json::from_value(collection["accountIds"].clone())?;
    let mut members = Roster::new();
    let mut seeds = BTreeMap::new();
    for id in ids {
        ensure!(
            !id.is_empty()
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                && !members.contains_key(&id)
        );
        let v: Value = desktop(root, &format!("codex_accounts/{id}.json"))?;
        ensure!(v["id"] == id && v["requires_reauth"] != true && v["openai_api_key"].is_null());
        let account = v["account_id"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .context("identity")?;
        let binding = binding::decode(v["egress_proxy_url"].as_str().context("binding")?)
            .map_err(anyhow::Error::msg)?;
        let route = Route::extract(root, &serde_json::to_value(&binding)?)?;
        let tokens = &v["tokens"];
        let access_token = tokens["access_token"].as_str().context("access token")?;
        ensure!(!access_token.trim().is_empty());
        seeds.insert(
            id.clone(),
            Tokens {
                access_token: access_token.into(),
                refresh_token: tokens["refresh_token"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_owned)
                    .context("refresh")?,
                expires: 0,
            },
        );
        let limits = Limits::read(&collection, &id);
        members.insert(
            id,
            Member {
                account,
                route,
                limits,
            },
        );
    }
    Ok(Package {
        policy: Policy::read(root, &collection)?,
        incremental,
        members,
        seeds,
    })
}
