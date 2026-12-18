const LIMIT: u64 = 128 * 1024 * 1024;
const COUNT: usize = 512;
const ERROR: &str = "PROXY_PROFILE_RESOURCE";
pub(super) fn relative(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 1024
        && !path.contains('\\')
        && Path::new(path)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}
fn read_bounded(path: &Path, remaining: u64) -> Result<Vec<u8>, String> {
    let file = fs::File::open(path).map_err(|_| ERROR)?;
    if !file.metadata().map_err(|_| ERROR)?.is_file() {
        return Err(ERROR.into());
    }
    let mut data = Vec::new();
    file.take(remaining + 1)
        .read_to_end(&mut data)
        .map_err(|_| ERROR)?;
    if data.len() as u64 > remaining {
        return Err("CATALOG_LIMIT".into());
    }
    Ok(data)
}
pub(crate) fn get(root:&Path,id: &str) -> Result<Vec<u8>, String> {
    if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ERROR.into());
    }
    let raw = read_bounded(&root.join("codex-proxy-assets").join(format!("{id}.json")), LIMIT * 2)?;
    let raw = String::from_utf8(raw).map_err(|_| ERROR)?;
    let encoded: String =
        super::super::super::crypto::decode(root,&raw).map_err(|_| ERROR)?;
    let bytes = STANDARD.decode(encoded).map_err(|_| ERROR)?;
    if bytes.len() as u64 > LIMIT || format!("{:x}", Sha256::digest(&bytes)) != id {
        return Err(ERROR.into());
    }
    Ok(bytes)
}
