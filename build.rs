//! Compile headless portions of the pinned Cockpit Tools sources. See UPSTREAM.md.
use std::{env, fs, path::PathBuf, process::Command};

const REV: &str = "d62beb45f1e4376b00e54615595e9ec087fa0d02";
const MODULES: &str = "src-tauri/src/modules";
const CORE: &str = "crates/cockpit-core/src";

fn read(file: &str) -> String {
    let root = env::var_os("COCKPIT_SOURCE").unwrap_or_else(|| "..".into());
    let result = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["--no-replace-objects", "show", &format!("{REV}:{file}")])
        .output()
        .expect("Git is required");
    assert!(
        result.status.success(),
        "Set COCKPIT_SOURCE to a Cockpit Tools Git checkout containing {REV}. See UPSTREAM.md: {file}"
    );
    String::from_utf8(result.stdout).unwrap()
}
// The commit is immutable. Ranges are inclusive and relative to the upstream
// file, avoiding a second checked-in copy of the desktop implementation.
fn parts(path: &str, ranges: &[(usize, usize)]) -> String {
    let text = read(&format!("{path}.rs"));
    let lines: Vec<_> = text.lines().collect();
    ranges
        .iter()
        .map(|&(a, b)| lines[a - 1..b.min(lines.len())].join("\n") + "\n")
        .collect()
}
fn desktop(name: &str, ranges: &[(usize, usize)]) -> String {
    parts(&format!("{MODULES}/{name}"), ranges)
}
fn save(name: &str, contents: String) {
    fs::write(
        PathBuf::from(env::var_os("OUT_DIR").unwrap()).join(name),
        contents,
    )
    .unwrap();
}
fn main() {
    println!("cargo:rerun-if-env-changed=COCKPIT_SOURCE");
    println!("cargo:rerun-if-changed=build.rs");
    save(
        "models.rs",
        parts(&format!("{CORE}/models/codex"), &[(1, 173)]),
    );
    save(
        "crypto.rs",
        parts(
            &format!("{CORE}/modules/account_file_crypto"),
            &[(3, 26), (90, 98), (130, 180)],
        ) + &desktop("secure_account_storage", &[(34, 45)]),
    );
    let oauth = parts(
        &format!("{CORE}/modules/codex_oauth"),
        &[
            (24, 24),
            (27, 27),
            (31, 31),
            (38, 38),
            (59, 72),
            (158, 171),
            (1152, 1174),
            (1184, 1186),
            (1192, 1293),
        ],
    )
    .replace(
        "pub async fn refresh_access_token_with_fallback(",
        "pub async fn refresh_access_token_with_fallback(client:&reqwest::Client, endpoint:&str,",
    )
    .replace("let client = reqwest::Client::new();", "")
    .replace(
        "client.post(TOKEN_ENDPOINT)",
        "client.post(endpoint).timeout(std::time::Duration::from_secs(30))",
    )
    .replace(
        "fn jwt_token_expiration_timestamp",
        "pub fn jwt_token_expiration_timestamp",
    )
    .replace("const TOKEN_ENDPOINT:", "pub const TOKEN_ENDPOINT:");
    assert!(!oauth.contains("Client::new"));
    save("oauth.rs", oauth);
    save(
        "quota.rs",
        desktop("codex_quota", &[(181, 222), (235, 266)]),
    );
    save(
        "catalog.rs",
        desktop("codex_model_catalog", &[(23, 36), (400, 574)]),
    );
    save(
        "embedded.json",
        read("resources/codex/codex_client_models.json"),
    );
    save(
        "network.rs",
        desktop("codex_proxy_network", &[(2, usize::MAX)]),
    );
    save(
        "binding.rs",
        desktop(
            "codex_proxy_catalog_binding",
            &[(4, 7), (11, 412), (631, 767), (780, 794)],
        ),
    );
    save(
        "mihomo.rs",
        desktop("codex_proxy_mihomo", &[(4, usize::MAX)]),
    );
    save(
        "profile.rs",
        desktop(
            "codex_proxy_native_profile",
            &[(18, 62), (107, 125), (158, 181)],
        ),
    );
    save(
        "assets.rs",
        desktop(
            "codex_proxy_native_assets",
            &[(16, 18), (39, 46), (55, 68), (86, 99)],
        )
        .replace("pub(super) fn get(id:", "pub(crate) fn get(root:&Path,id:")
        .replace("root()?.join", "root.join(\"codex-proxy-assets\").join")
        .replace(
            "secure_account_storage::deserialize_encrypted_snapshot(&raw)",
            "super::super::super::crypto::decode(root,&raw)",
        ),
    );
    save(
        "scheduler.rs",
        desktop("codex_local_access_native_scheduler", &[(103, 229)])
            + &desktop("codex_local_access_session_affinity", &[(5, 89)])
            + "}\n",
    );
    let chat = desktop(
        "codex_local_access_foundation",
        &[
            (711, 719),
            (1792, 1794),
            (2531, 2541),
            (3236, 3253),
            (3286, 3291),
            (3414, 3428),
        ],
    ) + &desktop("codex_local_access_http", &[(250, 369)])
        + &desktop(
            "codex_local_access_request_transform",
            &[(501, 1072), (1362, 1615), (1652, 1694), (1701, 1934)],
        );
    save(
        "chat.rs",
        chat.replace(
            "fn resolve_supported_model_alias(model: &str)",
            "fn resolve_supported_model_alias(model: &str, supported: &[String])",
        )
        .replace(
            "for alias in supported_codex_model_ids()",
            "for alias in supported.iter().cloned()",
        )
        .replace(".map(resolve_supported_model_alias)", ".map(str::to_owned)")
        .replace(
            "fn build_responses_body_from_chat_completions(",
            "fn build_responses_body_from_chat_completions(lite: bool,",
        )
        .replace(
            "codex_protocol::codex_model_uses_responses_lite(&model)",
            "lite",
        ),
    );
}
