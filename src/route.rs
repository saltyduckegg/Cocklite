use crate::package::{asset, field};
use crate::upstream::{
    binding, codex_proxy_network::NetworkOptions, codex_proxy_subscription_parser::native,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct Route {
    #[serde(default)]
    network: NetworkOptions,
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
            binding::validate_native_group(&v, true).map_err(anyhow::Error::msg)?;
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
            binding::validate_native_proxy(&v).map_err(anyhow::Error::msg)?;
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
            network: Default::default(),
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
            let mut o = items[0].clone();
            o["profile"] = serde_json::from_slice(&asset(root, field(&o, "profileId")?)?)?;
            let (profile, target, choices) = native::from_outbound(&o)
                .map_err(anyhow::Error::msg)?
                .context("profile")?;
            let p = serde_json::to_value(profile)?;
            let t = &target;
            let entry = field(t, "name")?;
            ensure!(t["rules"] != true && t["inventory"] != true);
            let mut g = Graph::new(json!(choices));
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
            let mut route = g.finish(entry)?;
            route.network = serde_json::from_value(b["network"].clone())?;
            return Ok(route);
        }
        ensure!(matches!(b["version"].as_u64(), Some(1 | 2)));
        let mut g = Graph::new(Value::Null);
        let (nodes, groups) = binding::runtime_parts(json!(items)).map_err(anyhow::Error::msg)?;
        for n in nodes {
            g.add(false, n)?;
        }
        for n in groups {
            g.add(true, n)?;
        }
        let mut route = g.finish("account-node")?;
        route.network = serde_json::from_value(b["network"].clone())?;
        Ok(route)
    }
    pub fn config(&self, port: u16, password: &str) -> Result<Value> {
        let mut g = Graph::new(Value::Null);
        for n in &self.nodes {
            g.add(false, n.clone())?;
        }
        for n in &self.groups {
            g.add(true, n.clone())?;
        }
        let graph = g.finish(&self.entry)?;
        ensure!(graph.nodes == self.nodes && graph.groups == self.groups);
        let mut cfg = json!({"port":port,"bind-address":"127.0.0.1","allow-lan":false,"mode":"rule","log-level":"silent","authentication":[format!("gateway:{password}")],"proxies":self.nodes,"proxy-groups":self.groups,"rules":[format!("MATCH,{}",self.entry)]});
        self.network.apply(&mut cfg).map_err(anyhow::Error::msg)?;
        Ok(cfg)
    }
}
