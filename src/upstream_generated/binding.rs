use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
pub use mihomo::{
    is_insecure, native_protocol, runtime_parts, validate_native_group, validate_native_proxy,
};

pub const PREFIX: &str = "cockpit-proxy://";
const INVALID: &str = "PROXY_RESOURCE_INVALID";
const UNSUPPORTED: &str = "PROXY_UNSUPPORTED_OPTION";
const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_ITEMS: usize = 512;

/// Native blocking leaves can remain inside a group without becoming an exit.
/// The other built-ins can bypass the configured proxy and remain unsupported.
pub fn is_blocking_builtin(name: &str) -> bool {
    matches!(name, "REJECT" | "REJECT-DROP")
}

pub(super) fn is_builtin_name(name: &str) -> bool {
    matches!(
        name,
        "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "PASS-RULE" | "COMPATIBLE"
    )
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Binding {
    version: u8,
    #[serde(default)]
    pub network: super::codex_proxy_network::NetworkOptions,
    #[serde(default)]
    insecure_tags: BTreeSet<String>,
    pub source_id: String,
    pub source_name: String,
    pub item_id: String,
    /// Picker context only; never changes the selected outbound or group policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    pub name: String,
    outbounds: Vec<Value>,
    /// Only display names; no server addresses or credentials returned by telemetry.
    names: BTreeMap<String, String>,
}

fn short_text(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && !s.chars().any(char::is_control)
        && !s.contains("://")
        && !s.contains("token=")
        && !s.contains("password=")
}
fn keys(value: &Value, allowed: &[&str]) -> Result<(), String> {
    let o = value.as_object().ok_or(INVALID)?;
    if o.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(UNSUPPORTED.into());
    }
    Ok(())
}
fn string(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|s| s.len() <= 8192 && !s.chars().any(char::is_control))
}
fn optional_strings(v: &Value, fields: &[&str]) -> Result<(), String> {
    if fields.iter().any(|f| v.get(f).is_some_and(|x| !string(x))) {
        return Err(INVALID.into());
    }
    Ok(())
}
pub(super) fn valid_dns_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
fn validate_tls(v: &Value) -> Result<(), String> {
    keys(
        v,
        &[
            "enabled",
            "server_name",
            "alpn",
            "utls",
            "reality",
            "ech",
            "insecure",
        ],
    )?;
    if v["enabled"] != true {
        return Err(INVALID.into());
    }
    if v.get("insecure").is_some_and(|v| !v.is_boolean()) {
        return Err(INVALID.into());
    }
    optional_strings(v, &["server_name"])?;
    if let Some(a) = v.get("alpn") {
        let a = a.as_array().ok_or(INVALID)?;
        if a.len() > 32 || a.iter().any(|s| !string(s)) {
            return Err(INVALID.into());
        }
    }
    if let Some(u) = v.get("utls") {
        keys(u, &["enabled", "fingerprint"])?;
        if u["enabled"] != true
            || !u["fingerprint"].as_str().is_some_and(|s| {
                [
                    "chrome",
                    "firefox",
                    "safari",
                    "ios",
                    "android",
                    "edge",
                    "360",
                    "qq",
                    "random",
                    "randomized",
                ]
                .contains(&s)
            })
        {
            return Err(INVALID.into());
        }
    }
    if let Some(ech) = v.get("ech") {
        keys(ech, &["enabled", "query_server_name"])?;
        if ech["enabled"] != true
            || v.get("reality").is_some()
            || ech
                .get("query_server_name")
                .is_some_and(|q| !q.as_str().is_some_and(valid_dns_name))
        {
            return Err(INVALID.into());
        }
    }
    if let Some(r) = v.get("reality") {
        keys(r, &["enabled", "public_key", "short_id"])?;
        if r["enabled"] != true
            || !r["public_key"]
                .as_str()
                .is_some_and(|s| URL_SAFE_NO_PAD.decode(s).is_ok_and(|b| b.len() == 32))
            || !r["short_id"].as_str().is_some_and(|s| {
                s.len() <= 16 && s.len() % 2 == 0 && s.bytes().all(|b| b.is_ascii_hexdigit())
            })
        {
            return Err(INVALID.into());
        }
    }
    Ok(())
}

/// Validate the resource envelope and host boundaries, preserving native engine
/// parameters. Legacy intermediate formats remain explicitly decoded below.
/// TLS exceptions declared by the node use the same capability validation.
pub fn validate_outbound(v: &Value) -> Result<(), String> {
    validate_outbound_capabilities(v)
}
fn validate_outbound_capabilities(v: &Value) -> Result<(), String> {
    if v["type"] == super::codex_proxy_subscription_parser::native::KIND {
        return super::codex_proxy_subscription_parser::native::valid_reference(v).then_some(()).ok_or_else(|| INVALID.into());
    }
    if v["type"] == "mihomo" {
        keys(v, &["type", "tag", "proxy"])?;
        return validate_native_proxy(&v["proxy"]);
    }
    let kind = v["type"].as_str().ok_or(INVALID)?;
    if ![
        "http",
        "socks",
        "shadowsocks",
        "vmess",
        "vless",
        "trojan",
        "hysteria2",
        "tuic",
    ]
    .contains(&kind)
    {
        return Err(UNSUPPORTED.into());
    }
    let mut permitted = vec!["type", "tag", "server", "server_port", "connect_timeout"];
    permitted.extend(match kind {
        "http" => vec!["username", "password", "tls"],
        "socks" => vec!["username", "password", "version"],
        "shadowsocks" => vec!["method", "password"],
        "vmess" => vec![
            "uuid",
            "security",
            "alter_id",
            "tls",
            "transport",
            "packet_encoding",
        ],
        "vless" => vec!["uuid", "flow", "tls", "transport", "packet_encoding"],
        "trojan" => vec!["password", "tls", "transport"],
        "hysteria2" => vec![
            "password",
            "tls",
            "obfs",
            "server_ports",
            "hop_interval",
            "hop_interval_max",
            "up_mbps",
            "down_mbps",
        ],
        "tuic" => vec![
            "uuid",
            "password",
            "tls",
            "congestion_control",
            "udp_relay_mode",
        ],
        _ => return Err(UNSUPPORTED.into()),
    });
    keys(v, &permitted)?;
    if matches!(kind, "vmess" | "vless" | "tuic")
        && !v["uuid"]
            .as_str()
            .is_some_and(|s| uuid::Uuid::parse_str(s).is_ok())
    {
        return Err(INVALID.into());
    }
    if matches!(kind, "shadowsocks" | "trojan" | "hysteria2" | "tuic")
        && !v["password"].as_str().is_some_and(|s| !s.is_empty())
    {
        return Err(INVALID.into());
    }
    if kind == "shadowsocks" && !v["method"].is_string() {
        return Err(INVALID.into());
    }
    if matches!(kind, "trojan" | "hysteria2" | "tuic") && v.get("tls").is_none() {
        return Err(INVALID.into());
    }
    if kind == "socks" && v["version"] != "5" {
        return Err(INVALID.into());
    }
    for (field, choices) in [
        ("version", &["5"][..]),
        (
            "method",
            &[
                "aes-128-gcm",
                "aes-192-gcm",
                "aes-256-gcm",
                "chacha20-ietf-poly1305",
                "xchacha20-ietf-poly1305",
                "2022-blake3-aes-128-gcm",
                "2022-blake3-aes-256-gcm",
                "2022-blake3-chacha20-poly1305",
            ][..],
        ),
        (
            "security",
            &["auto", "aes-128-gcm", "chacha20-poly1305", "zero", "none"][..],
        ),
        ("flow", &["xtls-rprx-vision"][..]),
        ("congestion_control", &["cubic", "new_reno", "bbr"][..]),
        ("udp_relay_mode", &["native", "quic"][..]),
        ("packet_encoding", &["xudp", "packetaddr"][..]),
    ] {
        if v.get(field)
            .is_some_and(|x| !x.as_str().is_some_and(|s| choices.contains(&s)))
        {
            return Err(UNSUPPORTED.into());
        }
    }
    let host = v["server"].as_str().ok_or(INVALID)?;
    if host.is_empty()
        || host.len() > 253
        || host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "/@?#".contains(c))
    {
        return Err(INVALID.into());
    }
    if let Some(ports) = v.get("server_ports") {
        let ports = ports.as_array().ok_or(INVALID)?;
        if kind != "hysteria2"
            || v.get("server_port").is_some()
            || ports.is_empty()
            || ports.len() > 128
            || ports
                .iter()
                .any(|item| !item.as_str().is_some_and(valid_hy2_server_port))
        {
            return Err(INVALID.into());
        }
    } else if !v["server_port"]
        .as_u64()
        .is_some_and(|n| (1..=65535).contains(&n))
    {
        return Err(INVALID.into());
    }
    if kind == "hysteria2" {
        for field in ["up_mbps", "down_mbps"] {
            if v.get(field)
                .is_some_and(|value| !value.as_u64().is_some_and(|n| n <= 1_000_000))
            {
                return Err(INVALID.into());
            }
        }
        let start = v.get("hop_interval").map(valid_hy2_interval).transpose()?;
        let max = v
            .get("hop_interval_max")
            .map(valid_hy2_interval)
            .transpose()?;
        if max.is_some() && (v.get("server_ports").is_none() || start.is_none() || max < start) {
            return Err(INVALID.into());
        }
        if start.is_some() && v.get("server_ports").is_none() {
            return Err(INVALID.into());
        }
    }
    optional_strings(
        v,
        &[
            "tag",
            "username",
            "password",
            "version",
            "method",
            "uuid",
            "security",
            "flow",
            "congestion_control",
            "udp_relay_mode",
            "packet_encoding",
        ],
    )?;
    if v.get("connect_timeout").is_some_and(|x| x != "10s")
        || v.get("alter_id").is_some_and(|x| x != 0)
    {
        return Err(INVALID.into());
    }
    if let Some(t) = v.get("tls") {
        validate_tls(t)?;
    }
    if let Some(t) = v.get("transport") {
        keys(t, &["type", "path", "host", "headers", "service_name"])?;
        if !matches!(t["type"].as_str(), Some("ws" | "httpupgrade" | "grpc")) {
            return Err(UNSUPPORTED.into());
        }
        optional_strings(t, &["path", "host", "service_name"])?;
        if let Some(h) = t.get("headers") {
            keys(h, &["Host"])?;
            if !string(&h["Host"]) {
                return Err(INVALID.into());
            }
        }
    }
    if let Some(o) = v.get("obfs") {
        keys(o, &["type", "password"])?;
        if o["type"] != "salamander" || !string(&o["password"]) {
            return Err(INVALID.into());
        }
    }
    Ok(())
}

fn valid_hy2_server_port(raw: &str) -> bool {
    let ports = raw.split(':').collect::<Vec<_>>();
    if ports.is_empty() || ports.len() > 2 {
        return false;
    }
    let Some(start) = ports[0].parse::<u16>().ok().filter(|n| *n > 0) else {
        return false;
    };
    ports.len() == 1 || ports[1].parse::<u16>().is_ok_and(|end| end >= start)
}
fn valid_hy2_interval(value: &Value) -> Result<u64, String> {
    let raw = value
        .as_str()
        .ok_or(INVALID)?
        .strip_suffix('s')
        .ok_or(INVALID)?;
    raw.parse::<u64>()
        .ok()
        .filter(|n| (1..=3600).contains(n))
        .ok_or_else(|| INVALID.into())
}

fn test_url(s: &str) -> Result<(), String> {
    let url = url::Url::parse(s).map_err(|_| INVALID)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || s.len() > 2048
    {
        return Err(INVALID.into());
    }
    Ok(())
}

fn validate(binding: &Binding) -> Result<(), String> {
    if binding.version == 3 {
        if binding.source_id.is_empty() || binding.item_id.is_empty() || binding.outbounds.len() != 1
            || !super::codex_proxy_subscription_parser::native::valid_reference(&binding.outbounds[0]) {
            return Err(INVALID.into());
        }
        return Ok(());
    }
    if !matches!(binding.version, 1 | 2)
        || [
            &binding.source_id,
            &binding.source_name,
            &binding.item_id,
            &binding.name,
        ]
        .iter()
        .any(|s| !short_text(s))
        || binding.group_id.as_ref().is_some_and(|id| !short_text(id))
        || binding.outbounds.is_empty()
        || binding.outbounds.len() > MAX_ITEMS
        || binding.names.len() != binding.outbounds.len()
    {
        return Err(INVALID.into());
    }
    let mut graph = BTreeMap::<String, Vec<String>>::new();
    for v in &binding.outbounds {
        let tag = v["tag"].as_str().ok_or(INVALID)?;
        if !short_text(tag)
            || is_builtin_name(tag)
            || !binding.names.get(tag).is_some_and(|n| short_text(n))
            || graph.contains_key(tag)
        {
            return Err(INVALID.into());
        }
        let kind = v["type"].as_str().ok_or(INVALID)?;
        let mut edges: Vec<String> = Vec::new();
        if kind == "mihomo-group" {
            keys(v, &["type", "tag", "group"])?;
            validate_native_group(&v["group"], true)?;
            let members = v["group"]["proxies"].as_array().ok_or(INVALID)?;
            if members.is_empty()
                || members.len() > MAX_ITEMS
                || (v["group"]["type"] == "select" && members.len() != 1)
            {
                return Err(INVALID.into());
            }
            for member in members {
                edges.push(member.as_str().ok_or(INVALID)?.into());
            }
        } else if matches!(kind, "selector" | "urltest") {
            keys(
                v,
                if kind == "selector" {
                    &["type", "tag", "outbounds", "default"]
                } else {
                    &["type", "tag", "outbounds", "url", "interval", "tolerance"]
                },
            )?;
            let members = v["outbounds"].as_array().ok_or(INVALID)?;
            if members.is_empty() || members.len() > MAX_ITEMS {
                return Err(INVALID.into());
            }
            for m in members {
                edges.push(m.as_str().ok_or(INVALID)?.into());
            }
            if kind == "selector" {
                if edges.len() != 1 || v["default"].as_str() != Some(edges[0].as_str()) {
                    return Err(INVALID.into());
                }
            } else {
                test_url(v["url"].as_str().ok_or(INVALID)?)?;
                let interval = v["interval"]
                    .as_str()
                    .and_then(|s| s.strip_suffix('s'))
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or(INVALID)?;
                if !(30..=86400).contains(&interval)
                    || !v["tolerance"].as_u64().is_some_and(|x| x <= 65535)
                {
                    return Err(INVALID.into());
                }
            }
        } else {
            validate_outbound_capabilities(v)?;
            if kind == "mihomo" {
                if let Some(dependency) = v["proxy"].get("dialer-proxy").and_then(Value::as_str)
                    .filter(|s| !s.is_empty() && *s != "DIRECT") {
                    edges.push(dependency.into());
                }
            }
        }
        graph.insert(tag.into(), edges);
    }
    fn visit(
        tag: &str,
        graph: &BTreeMap<String, Vec<String>>,
        visiting: &mut BTreeSet<String>,
        visited: &mut BTreeSet<String>,
        depth: usize,
    ) -> Result<(), String> {
        if is_blocking_builtin(tag) {
            return Ok(());
        }
        if visited.contains(tag) {
            return Ok(());
        }
        if depth > 16 || !visiting.insert(tag.into()) {
            return Err(INVALID.into());
        }
        for member in graph.get(tag).ok_or(INVALID)? {
            visit(member, graph, visiting, visited, depth + 1)?;
        }
        visiting.remove(tag);
        visited.insert(tag.into());
        Ok(())
    }
    let mut visited = BTreeSet::new();
    visit(
        "account-node",
        &graph,
        &mut BTreeSet::new(),
        &mut visited,
        0,
    )?;
    if binding
        .insecure_tags
        .iter()
        .any(|tag| !graph.contains_key(tag))
    {
        return Err(INVALID.into());
    }
    if visited.len() != graph.len() {
        return Err(INVALID.into());
    }
    Ok(())
}

pub fn decode(raw: &str) -> Result<Binding, String> {
    if raw.len() > MAX_BYTES * 2 {
        return Err(INVALID.into());
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(raw.strip_prefix(PREFIX).ok_or(INVALID)?)
        .map_err(|_| INVALID)?;
    if bytes.len() > MAX_BYTES {
        return Err(INVALID.into());
    }
    let binding: Binding = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
    binding.network.validate()?;
    validate(&binding)?;
    Ok(binding)
}
