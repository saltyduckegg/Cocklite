use crate::package::{asset, field};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct Route {
    entry: String,
    nodes: Vec<Value>,
    groups: Vec<Value>,
}

// Resolve names only inside this binding. Never consult the live catalog, a
// subscription URL, the picker context, or a host-wide proxy setting.
struct Graph {
    items: BTreeMap<String, (bool, Value)>,
    visiting: BTreeSet<String>,
    done: BTreeSet<String>,
    choices: Value,
}
impl Graph {
    fn add(&mut self, group: bool, v: Value) -> Result<()> {
        let name = field(&v, "name")?.to_string();
        ensure!(
            self.items.insert(name, (group, v)).is_none(),
            "ambiguous proxy name"
        );
        Ok(())
    }
    fn visit(&mut self, name: &str, out: &mut Route) -> Result<()> {
        if self.done.contains(name) || matches!(name, "REJECT" | "REJECT-DROP") {
            return Ok(());
        }
        ensure!(
            !matches!(
                name.trim().to_ascii_uppercase().as_str(),
                "DIRECT"
                    | "PASS"
                    | "PASS-RULE"
                    | "COMPATIBLE"
                    | "GLOBAL"
                    | "REJECT"
                    | "REJECT-DROP"
            ) && !name.contains([',', '\n', '\r'])
                && name.trim() == name
        );
        ensure!(
            self.visiting.len() < 64 && self.visiting.insert(name.into()),
            "cycle"
        );
        let (group, mut v) = self
            .items
            .remove(name)
            .context("missing route dependency")?;
        let kind = field(&v, "type")?.to_owned();
        if group {
            ensure!(matches!(
                kind.as_str(),
                "select" | "fallback" | "url-test" | "load-balance"
            ));
            for key in v.as_object().unwrap().keys() {
                ensure!(
                    matches!(
                        key.as_str(),
                        "type"
                            | "name"
                            | "proxies"
                            | "url"
                            | "interval"
                            | "tolerance"
                            | "timeout"
                            | "lazy"
                            | "strategy"
                            | "disable-udp"
                            | "max-failed-times"
                            | "expected-status"
                            | "default-selected"
                            | "empty-fallback"
                            | "hidden"
                            | "icon"
                    ),
                    "unsupported group option"
                );
            }
            let mut children: Vec<String> = serde_json::from_value(v["proxies"].clone())?;
            ensure!(!children.is_empty());
            if kind == "select"
                && let Some(selected) = self.choices.get(name).or(v.get("default-selected"))
            {
                let i = children
                    .iter()
                    .position(|s| s == selected)
                    .context("unknown selection")?;
                let first = children.remove(i);
                children.insert(0, first);
                v.as_object_mut().unwrap().remove("default-selected");
            }
            for child in &children {
                self.visit(child, out)?;
            }
            v["proxies"] = json!(children);
            v["empty-fallback"] = json!("REJECT");
            out.groups.push(v);
        } else {
            ensure!(matches!(
                kind.as_str(),
                "ss" | "ssr"
                    | "vmess"
                    | "vless"
                    | "trojan"
                    | "socks5"
                    | "http"
                    | "hysteria"
                    | "hysteria2"
                    | "tuic"
                    | "snell"
                    | "anytls"
                    | "wireguard"
                    | "mieru"
            ));
            field(&v, "server")?;
            ensure!(v["port"].as_u64().is_some_and(|p| (1..=65535).contains(&p)));
            for k in v.as_object().unwrap().keys() {
                ensure!(!matches!(
                    k.as_str(),
                    "interface-name"
                        | "routing-mark"
                        | "proxy"
                        | "provider"
                        | "use"
                        | "ip-version-override"
                ));
            }
            if v.get("dialer-proxy").is_some() {
                self.visit(field(&v, "dialer-proxy")?, out)?;
            }
            out.nodes.push(v);
        }
        self.visiting.remove(name);
        self.done.insert(name.into());
        Ok(())
    }
    fn finish(mut self, entry: &str) -> Result<Route> {
        let mut out = Route {
            entry: entry.into(),
            nodes: vec![],
            groups: vec![],
        };
        self.visit(entry, &mut out)?;
        ensure!(!out.nodes.is_empty());
        Ok(out)
    }
    fn new(choices: Value) -> Self {
        Self {
            items: BTreeMap::new(),
            visiting: BTreeSet::new(),
            done: BTreeSet::new(),
            choices,
        }
    }
}

fn provider(root: &Path, p: &Value, name: &str) -> Result<Vec<Value>> {
    let def = &p["config"]["proxy-providers"][name];
    ensure!(
        def.get("override").is_none()
            && def.get("filter").is_none()
            && def.get("exclude-filter").is_none()
            && def.get("exclude-type").is_none()
    );
    if def["payload"].is_array() {
        return Ok(serde_json::from_value(def["payload"].clone())?);
    }
    let path = field(def, "path")?;
    let bytes = asset(root, field(&p["files"], path)?)?;
    let doc: Value = serde_yaml::from_slice(&bytes)?;
    Ok(serde_json::from_value(doc["proxies"].clone())?)
}

impl Route {
    pub fn extract(root: &Path, b: &Value) -> Result<Self> {
        let items = b["outbounds"].as_array().context("no outbounds")?;
        if b["version"] == 3 {
            ensure!(items.len() == 1);
            let o = &items[0];
            ensure!(o["type"] == "mihomo-profile");
            let p = if let Some(id) = o["profileId"].as_str() {
                serde_json::from_slice(&asset(root, id)?)?
            } else {
                o["profile"].clone()
            };
            let t = &o["target"];
            let entry = field(t, "name")?;
            ensure!(t["rules"] != true && t["inventory"] != true);
            let mut g = Graph::new(o["selections"].clone());
            if let Some(name) = t["provider"].as_str() {
                for n in provider(root, &p, name)? {
                    g.add(false, n)?;
                }
            } else {
                let config = &p["config"];
                for n in config["proxies"].as_array().into_iter().flatten() {
                    g.add(false, n.clone())?;
                }
                let mut loaded = BTreeSet::new();
                for group in config["proxy-groups"].as_array().into_iter().flatten() {
                    g.add(true, group.clone())?;
                }
                // Expand only static providers reached from this group. Never copy their metadata.
                let mut pending = vec![entry.to_owned()];
                let mut seen = BTreeSet::new();
                while let Some(name) = pending.pop() {
                    if !seen.insert(name.clone()) {
                        continue;
                    }
                    let Some((is_group, mut item)) = g.items.get(&name).cloned() else {
                        continue;
                    };
                    if !is_group {
                        if let Some(d) = item["dialer-proxy"].as_str() {
                            pending.push(d.into())
                        }
                        continue;
                    }
                    if let Some(sources) = item.as_object_mut().unwrap().remove("use") {
                        let mut children = item["proxies"].as_array().cloned().unwrap_or_default();
                        for src in serde_json::from_value::<Vec<String>>(sources)? {
                            let add = loaded.insert(src.clone());
                            for n in provider(root, &p, &src)? {
                                children.push(n["name"].clone());
                                if add {
                                    g.add(false, n)?;
                                }
                            }
                        }
                        item["proxies"] = json!(children);
                        g.items.insert(name, (true, item.clone()));
                    }
                    pending.extend(serde_json::from_value::<Vec<String>>(
                        item["proxies"].clone(),
                    )?);
                }
            }
            return g.finish(entry);
        }
        ensure!(matches!(b["version"].as_u64(), Some(1 | 2)));
        let mut g = Graph::new(Value::Null);
        for o in items {
            let tag = field(o, "tag")?;
            let (group, mut v) = match field(o, "type")? {
                "mihomo" => (false, o["proxy"].clone()),
                "mihomo-group" => (true, o["group"].clone()),
                "selector" => {
                    if !o["default"].is_null() {
                        g.choices[tag] = o["default"].clone();
                    }
                    (true, json!({"type":"select","proxies":o["outbounds"]}))
                }
                "socks" | "http" => {
                    ensure!(o["tls"].is_null() && o["detour"].is_null());
                    (
                        false,
                        json!({"type":if o["type"]=="http"{"http"}else{"socks5"},"server":o["server"],"port":o["server_port"],"username":o["username"],"password":o["password"]}),
                    )
                }
                _ => bail!("unsupported binding"),
            };
            ensure!(v.is_object());
            v["name"] = json!(tag);
            g.add(group, v)?;
        }
        g.finish("account-node")
    }
    pub fn config(&self, port: u16, password: &str) -> Result<Value> {
        let mut g = Graph::new(Value::Null);
        for n in &self.nodes {
            g.add(false, n.clone())?;
        }
        for n in &self.groups {
            g.add(true, n.clone())?;
        }
        ensure!(g.finish(&self.entry)? == *self);
        Ok(
            json!({"port":port,"bind-address":"127.0.0.1","allow-lan":false,"mode":"rule","log-level":"silent","authentication":[format!("gateway:{password}")],"proxies":self.nodes,"proxy-groups":self.groups,"rules":[format!("MATCH,{}",self.entry)]}),
        )
    }
}
