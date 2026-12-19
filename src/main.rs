mod api;
mod package;
mod policy;
mod protocol;
mod route;
mod runtime;
#[cfg(test)]
mod tests;
mod upstream;
use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use futures_util::{StreamExt, stream};
use std::{fs, path::PathBuf, sync::Arc, time::Duration};

#[derive(Parser)]
#[command(version)]
struct Args {
    /// Private key/state directory; no implicit desktop discovery.
    #[arg(long)]
    root: PathBuf,
    #[arg(long, default_value_t = 18291)]
    port: u16,
    #[command(subcommand)]
    action: Action,
}
#[derive(Subcommand)]
enum Action {
    InitSigner,
    InitServer,
    Export {
        desktop: PathBuf,
        output: PathBuf,
        #[arg(long)]
        incremental: bool,
    },
    Serve {
        #[arg(long, default_value = "/usr/local/bin/mihomo")]
        mihomo: PathBuf,
        /// Optional unauthenticated liveness listener; serves no API routes.
        #[arg(long)]
        health_port: Option<u16>,
    },
    Status,
    Preview {
        file: PathBuf,
    },
    Apply {
        file: PathBuf,
        revision: u64,
    },
    Rollback {
        revision: u64,
    },
}
#[tokio::main]
async fn main() {
    if let Err(error) = run(Args::parse()).await {
        // The HTTP control surface intentionally returns a generic error, but
        // the local CLI is also used by the installer and must leave the
        // operator enough context to distinguish a bad package from a failed
        // engine or revision check.
        eprintln!("Operation failed: {error:#}");
        std::process::exit(1)
    }
}
async fn run(args: Args) -> Result<()> {
    let root = args.root;
    let secret = |name: &str| -> Result<String> {
        let s = fs::read_to_string(root.join(name))?.trim().to_owned();
        ensure!(s.len() >= 32);
        Ok(s)
    };
    match args.action {
        Action::InitSigner => package::init(&root, false),
        Action::InitServer => package::init(&root, true),
        Action::Export {
            desktop,
            output,
            incremental,
        } => {
            let p = package::export(&desktop, incremental)?;
            package::write(&output, &package::seal(&root, &p)?)?;
            println!("Exported {} members", p.members.len());
            Ok(())
        }
        Action::Serve {
            mihomo,
            health_port,
        } => {
            let lock = fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(root.join("owner.lock"))?;
            lock.try_lock()?;
            // systemd kills the entire cgroup on restart. Remove stale private
            // engine configs only after acquiring this state's owner lock.
            for entry in fs::read_dir(&root)? {
                let entry = entry?;
                if entry.file_type()?.is_dir()
                    && entry
                        .file_name()
                        .to_string_lossy()
                        .strip_prefix("engine-")
                        .is_some_and(|s| {
                            s.len() == 6 && s.bytes().all(|b| b.is_ascii_alphanumeric())
                        })
                    && entry.path().join(".cocklite-worker").is_file()
                {
                    fs::remove_dir_all(entry.path())?;
                }
            }
            let api = secret("api.key")?;
            let admin = secret("admin.key")?;
            ensure!(api != admin);
            let server = Arc::new(runtime::Runtime::new(root, mihomo)?);
            server.restore().await?;
            let listener =
                tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, args.port)).await?;
            if let Some(port) = health_port {
                let health =
                    tokio::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, port)).await?;
                tokio::spawn(async move {
                    let _ = axum::serve(health, api::health()).await;
                });
            }
            let background = server.clone();
            tokio::spawn(async move {
                loop {
                    let lanes = background.pool.read().await.clone();
                    stream::iter(lanes)
                        .for_each_concurrent(5, |l| {
                            let s = background.clone();
                            async move {
                                if l.ready().await && s.probe(&l).await.is_err() {
                                    eprintln!("Quota check unavailable");
                                }
                            }
                        })
                        .await;
                    tokio::time::sleep(Duration::from_secs(300)).await;
                }
            });
            axum::serve(
                listener,
                api::router(api::App {
                    runtime: server,
                    api,
                    admin,
                }),
            )
            .await?;
            Ok(())
        }
        action => {
            let (op, rev, file) = match action {
                Action::Preview { file } => ("preview", 0, Some(file)),
                Action::Apply { file, revision } => ("apply", revision, Some(file)),
                Action::Rollback { revision } => ("rollback", revision, None),
                _ => ("status", 0, None),
            };
            let result = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()?
                .post(format!("http://127.0.0.1:{}/control/{op}/{rev}", args.port))
                .bearer_auth(secret("admin.key")?)
                .body(file.map(fs::read).transpose()?.unwrap_or_default())
                .send()
                .await?
                .error_for_status()?
                .json::<serde_json::Value>()
                .await?;
            println!("{result}");
            Ok(())
        }
    }
}
