use crate::package::{self, Member, Package, Roster, Tokens, field};
use crate::policy::Policy;
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{Client, Proxy};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    process::{Child, Command},
    sync::{Mutex, OwnedSemaphorePermit, RwLock, Semaphore},
    time::sleep,
};

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub struct Targets {
    pub oauth: String,
    pub quota: String,
    pub responses: String,
}
impl Default for Targets {
    fn default() -> Self {
        Self {
            oauth: "https://auth.openai.com/oauth/token".into(),
            quota: "https://chatgpt.com/backend-api/wham/usage".into(),
            responses: "https://chatgpt.com/backend-api/codex/responses".into(),
        }
    }
}

struct Engine {
    child: Mutex<Child>,
    _dir: tempfile::TempDir,
}
pub struct Lane {
    pub id: String,
    pub member: Member,
    pub client: Client,
    engine: Option<Engine>,
    until: AtomicU64,
    quota: AtomicU64,
    concurrency: Arc<Semaphore>,
}
pub type Pool = Vec<Arc<Lane>>;
pub struct Runtime {
    pub root: PathBuf,
    pub binary: PathBuf,
    pub targets: Targets,
    pub pool: RwLock<Pool>,
    pub cursor: AtomicUsize,
    pub policy: RwLock<Policy>,
    affinity: Mutex<BTreeMap<String, (String, u64)>>,
    update: Mutex<()>,
    locks: std::sync::Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
    /// Retained only as fixture metadata; routing is always performed by the
    /// configured external engine below.
    #[allow(dead_code)]
    pub proxies: BTreeMap<String, u16>,
}
impl Runtime {
    pub fn new(root: PathBuf, binary: PathBuf) -> Result<Self> {
        let s = Self {
            root,
            binary,
            targets: Targets::default(),
            pool: Default::default(),
            cursor: Default::default(),
            policy: RwLock::new(Policy::default()),
            affinity: Default::default(),
            update: Default::default(),
            locks: Default::default(),
            proxies: Default::default(),
        };
        s.db()?.execute_batch("CREATE TABLE IF NOT EXISTS secrets(id TEXT PRIMARY KEY,account TEXT NOT NULL,tokens TEXT NOT NULL,generation INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS owners(fingerprint BLOB PRIMARY KEY,id TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS config(singleton INTEGER PRIMARY KEY CHECK(singleton=1),active TEXT NOT NULL,previous TEXT,revision INTEGER NOT NULL);
        INSERT OR IGNORE INTO config VALUES(1,'{}',NULL,0);")?;
        Ok(s)
    }
    pub fn db(&self) -> Result<Connection> {
        Ok(Connection::open(self.root.join("gateway.db"))?)
    }
    fn config(&self) -> Result<(Roster, Option<String>, u64)> {
        let (active, old, revision): (String, _, _) =
            self.db()?
                .query_row("SELECT active,previous,revision FROM config", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?;
        Ok((serde_json::from_str(&active)?, old, revision))
    }
    async fn launch(&self, id: &str, m: &Member) -> Result<Arc<Lane>> {
        let pw = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 24]>());
        let socket = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = socket.local_addr()?.port();
        let cfg = m.route.config(port, &pw)?;
        let dir = tempfile::Builder::new()
            .prefix("engine-")
            .tempdir_in(&self.root)?;
        package::write(&dir.path().join(".cocklite-worker"), b"")?;
        package::write(
            &dir.path().join("config.yaml"),
            serde_yaml::to_string(&cfg)?.as_bytes(),
        )?;
        drop(socket);
        let engine = {
            let mut cmd = Command::new(&self.binary);
            cmd.arg("-d")
                .arg(dir.path())
                .env_clear()
                .env("GOMAXPROCS", "2")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            #[cfg(windows)]
            if let Some(v) = std::env::var_os("SystemRoot") {
                cmd.env("SystemRoot", v);
            }
            let mut child = cmd.spawn()?;
            let mut ready = false;
            for _ in 0..100 {
                sleep(Duration::from_millis(50)).await;
                ensure!(child.try_wait()?.is_none());
                if matches!(
                    tokio::time::timeout(
                        Duration::from_millis(100),
                        tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
                    )
                    .await,
                    Ok(Ok(_))
                ) {
                    ready = true;
                    break;
                }
            }
            ensure!(ready);
            Some(Engine {
                child: Mutex::new(child),
                _dir: dir,
            })
        };
        let proxy = Proxy::all(format!("http://127.0.0.1:{port}"))?.basic_auth("gateway", &pw);
        let client = Client::builder()
            .no_proxy()
            .proxy(proxy)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(180))
            .build()?;
        Ok(Arc::new(Lane {
            id: id.into(),
            member: m.clone(),
            client,
            engine,
            until: Default::default(),
            quota: Default::default(),
            concurrency: Arc::new(Semaphore::new(m.limits.max.max(1))),
        }))
    }
    async fn prepare(&self, next: &Roster) -> Result<Pool> {
        let current = self.pool.read().await.clone();
        let mut lanes = vec![];
        for (id, m) in next {
            if let Some(old) = current
                .iter()
                .find(|l| &l.id == id && l.member.account == m.account && l.member.route == m.route)
                && old.alive().await
            {
                lanes.push(old.clone());
                continue;
            }
            lanes.push(self.launch(id, m).await?);
        }
        Ok(lanes)
    }
    pub async fn restore(&self) -> Result<()> {
        let active = self.config()?.0;
        let lanes = self.prepare(&active).await?;
        *self.pool.write().await = lanes;
        Ok(())
    }
    // Only this task publishes a pool. Active requests own their lane and
    // therefore its child process until their response stream is dropped.
    pub async fn change(&self, package: Option<Package>, commit: Option<u64>) -> Result<Value> {
        let _serial = self.update.lock().await;
        let (current, previous, revision) = self.config()?;
        let package_policy = package.as_ref().map(|p| p.policy.clone());
        let (next, seeds) = if let Some(p) = package {
            let mut next = if p.incremental {
                current.clone()
            } else {
                Roster::new()
            };
            next.extend(p.members);
            (next, p.seeds)
        } else {
            (
                serde_json::from_str(&previous.context("no rollback")?)?,
                BTreeMap::new(),
            )
        };
        let report = json!({"revision":revision,"added":next.keys().filter(|id|!current.contains_key(*id)).collect::<Vec<_>>(),"removed":current.keys().filter(|id|!next.contains_key(*id)).collect::<Vec<_>>(),"changed":next.iter().filter(|(id,m)|current.get(*id).is_some_and(|old|old.route!=m.route)).map(|(id,_)|id).collect::<Vec<_>>()});
        let Some(expected) = commit else {
            return Ok(report);
        };
        ensure!(expected == revision);
        let lanes = self.prepare(&next).await?;
        {
            let mut db = self.db()?;
            let tx = db.transaction()?;
            for (id, m) in &next {
                if let Some(seed) = seeds.get(id) {
                    Self::reserve(&tx, id, &seed.refresh_token)?;
                    tx.execute(
                        "INSERT OR IGNORE INTO secrets(id,account,tokens) VALUES(?,?,?)",
                        params![id, m.account, serde_json::to_string(seed)?],
                    )?;
                }
                ensure!(
                    tx.query_row("SELECT account FROM secrets WHERE id=?", [id], |r| r
                        .get::<_, String>(0))?
                        == m.account,
                    "identity changed"
                );
            }
            tx.execute(
                "UPDATE config SET previous=active,active=?,revision=revision+1",
                [serde_json::to_string(&next)?],
            )?;
            tx.commit()?;
        }
        if let Some(p) = package_policy {
            *self.policy.write().await = p;
        }
        let mut live = self.pool.write().await;
        *live = lanes;
        Ok(json!({"revision":revision+1,"members":live.len()}))
    }
    pub async fn status(&self) -> Result<Value> {
        let pool = self.pool.read().await;
        let mut rows = vec![];
        for lane in pool.iter() {
            let generation: u64 = self.db()?.query_row(
                "SELECT generation FROM secrets WHERE id=?",
                [&lane.id],
                |r| r.get(0),
            )?;
            rows.push(json!({"id":lane.id,"generation":generation,"available":lane.ready().await,"quota_checked":lane.quota.load(Ordering::Relaxed),"retry_at":lane.until.load(Ordering::Relaxed)}));
        }
        Ok(json!({"revision":self.config()?.2,"members":rows}))
    }
    pub async fn candidates(&self) -> Pool {
        let mut pool = self.pool.read().await.clone();
        let len = pool.len();
        if len > 0 {
            pool.rotate_left(self.cursor.fetch_add(1, Ordering::Relaxed) % len);
        }
        pool
    }
    pub async fn candidates_for(&self, session: Option<&str>, model: &str) -> Pool {
        let mut all = self.candidates().await;
        all.retain(|lane| {
            !lane.member.limits.paused && !lane.member.limits.excluded.contains(model)
        });
        let Some(session) = session.filter(|s| !s.is_empty()) else {
            return all;
        };
        let now = now();
        if let Some((id, _until)) = self
            .affinity
            .lock()
            .await
            .get(session)
            .cloned()
            .filter(|(_, u)| *u > now)
        {
            let mut out = all;
            out.sort_by_key(|l| if l.id == id { 0 } else { 1 });
            return out;
        }
        all
    }
    pub async fn remember(&self, session: Option<&str>, lane: &Lane) {
        if let Some(s) = session.filter(|s| !s.is_empty()) {
            let ttl = self.policy.read().await.affinity_ms / 1000;
            if ttl == 0 {
                return;
            }
            self.affinity
                .lock()
                .await
                .insert(s.to_string(), (lane.id.clone(), now() + ttl.max(1)));
        }
    }
    pub async fn permit(&self, lane: &Arc<Lane>) -> Result<OwnedSemaphorePermit> {
        lane.concurrency
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!("account concurrency limit"))
    }
    // A renamed desktop file must not reintroduce a previously rotated token
    // under a second local ID. Team members can share a workspace account ID.
    fn reserve(db: &Connection, id: &str, refresh: &str) -> Result<()> {
        use sha2::{Digest, Sha256};
        let fingerprint = Sha256::digest(refresh.as_bytes()).to_vec();
        db.execute(
            "INSERT OR IGNORE INTO owners VALUES(?,?)",
            params![fingerprint, id],
        )?;
        ensure!(
            db.query_row(
                "SELECT id FROM owners WHERE fingerprint=?",
                [fingerprint],
                |r| r.get::<_, String>(0)
            )? == id
        );
        Ok(())
    }
    async fn refresh(&self, l: &Lane) -> Result<String> {
        let lock = self
            .locks
            .lock()
            .unwrap()
            .entry(l.id.clone())
            .or_default()
            .clone();
        let _guard = lock.lock().await;
        let raw: String = self.db()?.query_row(
            "SELECT tokens FROM secrets WHERE id=? AND account=?",
            params![l.id, l.member.account],
            |r| r.get(0),
        )?;
        let mut tokens: Tokens = serde_json::from_str(&raw)?;
        let expiry = jwt_exp(&tokens.access_token).unwrap_or(tokens.expires);
        if expiry > now() + 90 {
            return Ok(tokens.access_token);
        }
        let res=l.client.post(&self.targets.oauth)
            .timeout(Duration::from_secs(30))
            .json(&json!({"client_id":"app_EMoamEEZ73f0CkXaXp7hrann","grant_type":"refresh_token","refresh_token":tokens.refresh_token}))
            .send().await?;
        ensure!(res.status().is_success());
        let body: Value = res.json().await?;
        tokens.access_token = field(&body, "access_token")?.into();
        if let Ok(r) = field(&body, "refresh_token") {
            tokens.refresh_token = r.into();
        }
        tokens.expires = now() + body["expires_in"].as_u64().unwrap_or(3600).min(86400);
        let mut db = self.db()?;
        let tx = db.transaction()?;
        Self::reserve(&tx, &l.id, &tokens.refresh_token)?;
        ensure!(
            tx.execute(
                "UPDATE secrets SET tokens=?,generation=generation+1 WHERE id=?",
                params![serde_json::to_string(&tokens)?, l.id]
            )? == 1
        );
        tx.commit()?;
        Ok(tokens.access_token)
    }
    pub async fn token(self: &Arc<Self>, l: &Arc<Lane>) -> Result<String> {
        ensure!(l.ready().await);
        // A downstream disconnect must never cancel a rotating OAuth exchange.
        let (s, l) = (self.clone(), l.clone());
        tokio::spawn(async move { s.refresh(&l).await }).await?
    }
    pub async fn probe(self: &Arc<Self>, l: &Arc<Lane>) -> Result<()> {
        let token = self.token(l).await?;
        let res = l
            .authorize(l.client.get(&self.targets.quota), token)
            .timeout(Duration::from_secs(30))
            .send()
            .await?;
        ensure!(res.status().is_success());
        let body: Value = res.json().await?;
        l.quota.store(now(), Ordering::Relaxed);
        let rate = &body["rate_limit"];
        for (key, floor) in [
            ("primary_window", l.member.limits.floors[0]),
            ("secondary_window", l.member.limits.floors[1]),
        ] {
            if let Some(used) = rate[key]["used_percent"].as_f64()
                && (100.0 - used).max(0.0) <= floor as f64
            {
                l.cool(
                    rate[key]["reset_after_seconds"]
                        .as_u64()
                        .or_else(|| {
                            rate[key]["reset_at"]
                                .as_u64()
                                .map(|at| at.saturating_sub(now()))
                        })
                        .unwrap_or(300),
                );
            }
        }
        if rate["limit_reached"] == true || rate["allowed"] == false {
            l.cool(
                rate["primary_window"]["reset_after_seconds"]
                    .as_u64()
                    .unwrap_or(300),
            );
        }
        Ok(())
    }
}
fn jwt_exp(token: &str) -> Option<u64> {
    let data = URL_SAFE_NO_PAD.decode(token.split('.').nth(1)?).ok()?;
    serde_json::from_slice::<Value>(&data).ok()?["exp"].as_u64()
}
impl Lane {
    async fn alive(&self) -> bool {
        match &self.engine {
            Some(e) => matches!(e.child.lock().await.try_wait(), Ok(None)),
            None => true,
        }
    }
    pub async fn ready(&self) -> bool {
        self.until.load(Ordering::Relaxed) <= now() && self.alive().await
    }
    pub fn cool(&self, seconds: u64) {
        self.until
            .fetch_max(now() + seconds.clamp(1, 86400), Ordering::Relaxed);
    }
    pub fn authorize(&self, b: reqwest::RequestBuilder, token: String) -> reqwest::RequestBuilder {
        b.bearer_auth(token)
            .header("ChatGPT-Account-Id", &self.member.account)
            .header("originator", "codex_cli_rs")
            .header("User-Agent", "codex_cli_rs/0.104.0")
    }
}
