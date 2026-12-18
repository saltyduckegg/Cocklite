fn native_sort_ranked<T>(
    host: &NativeHostBridge,
    accounts: &mut [T],
    collection: &CodexLocalAccessCollection,
    namespace: &str,
    id: impl Fn(&T) -> &str,
    rank: impl Fn(&T) -> NativeAccountRank,
) {
    use CodexLocalAccessRoutingStrategy as Strategy;
    if accounts.len() < 2 {
        return;
    }
    if collection.routing_strategy == Strategy::Random {
        accounts.shuffle(&mut rand::thread_rng());
    }
    accounts.sort_by_key(&rank);
    if collection.routing_strategy == Strategy::Random {
        return;
    }
    let cursor = host
        .routing_cursors
        .lock()
        .ok()
        .and_then(|cursors| cursors.get(namespace).cloned());
    let first_rank = rank(&accounts[0]);
    let end = accounts
        .iter()
        .take_while(|account| rank(account) == first_rank)
        .count();
    if end < 2 {
        return;
    }
    if collection.routing_strategy == Strategy::Custom {
        let mut rng = rand::thread_rng();
        let ranks: HashMap<String, f64> = accounts[..end]
            .iter()
            .map(|account| {
                let weight = collection
                    .custom_routing_rules
                    .iter()
                    .find(|rule| rule.account_id == id(account))
                    .map_or(1, |rule| rule.weight.max(1));
                (
                    id(account).to_owned(),
                    -rng.gen_range(f64::MIN_POSITIVE..1.0f64).ln() / f64::from(weight),
                )
            })
            .collect();
        accounts[..end].sort_by(|left, right| ranks[id(left)].total_cmp(&ranks[id(right)]));
        return;
    }
    let start = if let Some((last, _)) = cursor {
        if let Some(index) = accounts[..end]
            .iter()
            .position(|account| id(account) == last)
        {
            (index + 1) % end
        } else {
            // Cooling down a previous member must not reset this caller's turn.
            let previous = collection.account_ids.iter().position(|id| id == &last);
            accounts[..end]
                .iter()
                .position(|account| {
                    previous.is_some_and(|previous| {
                        collection
                            .account_ids
                            .iter()
                            .position(|item| item == id(account))
                            .is_some_and(|index| index > previous)
                    })
                })
                .unwrap_or(0)
        }
    } else {
        0
    };
    accounts[..end].rotate_left(start);
}

fn native_commit_routing_cursor(host: &NativeHostBridge, namespace: &str, account: &str) {
    if let Ok(mut cursors) = host.routing_cursors.lock() {
        if !cursors.contains_key(namespace) && cursors.len() >= NATIVE_ROUTING_CURSOR_LIMIT {
            // This is disposable rotation state, not durable continuity history.
            if let Some(key) = cursors.keys().next().cloned() {
                cursors.remove(&key);
            }
        }
        let cursor = cursors.entry(namespace.to_owned()).or_default();
        cursor.0 = account.to_owned();
        cursor.1 = cursor.1.wrapping_add(1);
    }
}

fn native_soft_binding_key(caller: &str, model: &str, identity: &str) -> String {
    serde_json::to_string(&(caller, model, identity)).unwrap_or_default()
}

// A child may inherit its parent's preference, but owns only its local keys.
// Distinct session/thread aliases without an explicit parent retain their
// ordinary alias behavior; the parent relationship is authoritative here.
fn native_soft_binding_ids<'a>(
    session: Option<&'a str>,
    thread: Option<&'a str>,
    parent: Option<&'a str>,
) -> (Vec<&'a str>, Option<&'a str>) {
    let parent = parent.filter(|parent| {
        thread.is_some_and(|thread| thread != *parent)
            || session.is_some_and(|session| session != *parent)
    });
    // Codex children may retain the root session while naming an immediate
    // parent from another level. An independent child thread is its sole local
    // routing identity; never publish the shared root session as a child alias.
    if let Some(parent) = parent {
        let local = thread
            .filter(|thread| *thread != parent)
            .or_else(|| session.filter(|session| *session != parent));
        return (local.into_iter().collect(), Some(parent));
    }
    let order = [session, thread];
    let mut local = Vec::new();
    for id in order.into_iter().flatten() {
        if Some(id) != parent && !local.contains(&id) {
            local.push(id);
        }
    }
    (local, parent)
}
struct NativeSoftBinding {
    id: uuid::Uuid,
    account: String,
    at: i64,
}

#[derive(Default)]
struct NativeSoftBindings {
    epoch: u64,
    entries: HashMap<Arc<str>, NativeSoftBinding>,
    by_id: HashMap<uuid::Uuid, Arc<str>>,
    order: std::collections::BTreeSet<(i64, Arc<str>)>,
}

impl NativeSoftBindings {
    fn remove(&mut self, key: &str) {
        if let Some((key, old)) = self.entries.remove_entry(key) {
            self.order.remove(&(old.at, key));
            self.by_id.remove(&old.id);
        }
    }

    fn remove_accounts(&mut self, accounts: &HashSet<String>) {
        self.entries.retain(|key, entry| {
            if !accounts.contains(&entry.account) {
                return true;
            }
            self.order.remove(&(entry.at, key.clone()));
            self.by_id.remove(&entry.id);
            false
        });
    }

    fn touch(&mut self, key: &str, at: i64) {
        if let Some(entry) = self.entries.get_mut(key) {
            let key = self.by_id[&entry.id].clone();
            self.order.remove(&(entry.at, key.clone()));
            entry.at = at;
            self.order.insert((at, key));
        }
    }

    fn prune(&mut self, epoch: u64, enabled: bool, ttl: i64) {
        if self.epoch != epoch || !enabled {
            self.entries.clear();
            self.by_id.clear();
            self.order.clear();
            self.epoch = epoch;
            return;
        }
        let now = now_ms();
        while let Some((at, key)) = self.order.first() {
            if now.saturating_sub(*at) < ttl {
                break;
            }
            self.remove(&key.clone());
        }
    }

    fn bind(&mut self, key: String, account: &str, at: i64) -> uuid::Uuid {
        if let Some(entry) = self
            .entries
            .get(key.as_str())
            .filter(|v| v.account == account)
        {
            let id = entry.id;
            self.touch(&key, at);
            return id;
        }
        self.remove(&key);
        let key: Arc<str> = key.into();
        let id = uuid::Uuid::new_v4();
        self.entries.insert(
            key.clone(),
            NativeSoftBinding {
                id,
                account: account.into(),
                at,
            },
        );
        self.by_id.insert(id, key.clone());
        self.order.insert((at, key));
        id
    }

}
