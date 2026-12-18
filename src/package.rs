use crate::route::Route;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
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
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, io::Write, path::Path};

#[derive(Serialize, Deserialize, Clone)]
pub struct Member {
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

fn desktop(root: &Path, file: &str) -> Result<Value> {
    let raw: Value = serde_json::from_slice(&fs::read(root.join(file))?)?;
    if raw.get("ciphertext").is_none() {
        return Ok(raw);
    }
    ensure!(raw["algorithm"] == "AES-256-GCM" && raw["version"] == 1);
    let cipher = Aes256Gcm::new(&key(root, "secure-account-storage.key")?.into());
    let nonce = STANDARD.decode(field(&raw, "nonce")?)?;
    ensure!(nonce.len() == 12);
    let clear = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            STANDARD.decode(field(&raw, "ciphertext")?)?.as_ref(),
        )
        .map_err(|_| anyhow!("desktop key"))?;
    Ok(serde_json::from_slice(&clear)?)
}
pub fn asset(root: &Path, id: &str) -> Result<Vec<u8>> {
    ensure!(id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()));
    let encoded = desktop(root, &format!("codex-proxy-assets/{id}.json"))?;
    let data = STANDARD.decode(encoded.as_str().context("invalid asset")?)?;
    ensure!(format!("{:x}", Sha256::digest(&data)) == id);
    Ok(data)
}
pub fn export(root: &Path, incremental: bool) -> Result<Package> {
    let collection = desktop(root, "codex_local_access.json")?;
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
        let v = desktop(root, &format!("codex_accounts/{id}.json"))?;
        ensure!(v["id"] == id && v["requires_reauth"] != true && v["openai_api_key"].is_null());
        let account = field(&v, "account_id")?.to_owned();
        let binding = field(&v, "egress_proxy_url")?
            .strip_prefix("cockpit-proxy://")
            .context("account needs Clash binding")?;
        let route = Route::extract(
            root,
            &serde_json::from_slice(&URL_SAFE_NO_PAD.decode(binding)?)?,
        )?;
        let tokens = &v["tokens"];
        seeds.insert(
            id.clone(),
            Tokens {
                access_token: field(tokens, "access_token")?.into(),
                refresh_token: field(tokens, "refresh_token")?.into(),
                expires: 0,
            },
        );
        members.insert(id, Member { account, route });
    }
    Ok(Package {
        incremental,
        members,
        seeds,
    })
}
