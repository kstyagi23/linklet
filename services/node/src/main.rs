use std::future::Future;
use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

use chrono::Utc;
use clap::{Parser, Subcommand};
use linklet_core::{
    DesiredState, RevisionRecord, WorkerHeartbeat, WorkerScope, check_revision,
    semantic_desired_hash, validate_desired_state, validate_initial_worker_adapter,
};
use linklet_node::command::NativeExecutor;
use linklet_node::firewall::{ForwardingMode, NetworkPolicy, render_nft};
use linklet_node::reconcile::{Reconciler, slots_for};
use linklet_node::store::ProtectedStore;
use linklet_node::transport::{ControlClient, Credentials, backoff, enroll, rotate_credentials};
use linklet_node::{NodeError, Result};
use rand::Rng;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "linklet-node",
    version,
    about = "Outbound-mTLS Linux WireGuard enforcement worker"
)]
struct Cli {
    #[command(subcommand)]
    command: Operation,
}

#[derive(Subcommand)]
enum Operation {
    Enroll {
        #[arg(long, env = "LINKLET_CONTROL_PLANE_URL")]
        control_plane_url: String,
        #[arg(long)]
        name: String,
        #[arg(
            long,
            env = "LINKLET_NODE_STATE_DIR",
            default_value = "/var/lib/linklet/node"
        )]
        state_dir: PathBuf,
        /// Token is read once from stdin, never from process arguments or a persisted file.
        #[arg(long, required = true)]
        token_stdin: bool,
        #[arg(long)]
        enrollment_ca: Option<PathBuf>,
        #[arg(long)]
        insecure_loopback_dev: bool,
    },
    Run {
        #[arg(
            long,
            env = "LINKLET_NODE_STATE_DIR",
            default_value = "/var/lib/linklet/node"
        )]
        state_dir: PathBuf,
        #[arg(
            long,
            value_enum,
            env = "LINKLET_NODE_FORWARDING_MODE",
            default_value = "routed"
        )]
        forwarding_mode: ForwardingMode,
        #[arg(long, env = "LINKLET_NODE_EGRESS_INTERFACE")]
        egress_interface: Option<String>,
        /// Runtime HTTPS target override, retaining the protected identity and CA pin.
        #[arg(long)]
        worker_url: Option<String>,
        #[arg(long, env = "LINKLET_NODE_HEARTBEAT_SECONDS", default_value = "10", value_parser = clap::value_parser!(u64).range(5..=20))]
        heartbeat_seconds: u64,
        #[arg(long)]
        dry_run: bool,
    },
    Rotate {
        #[arg(
            long,
            env = "LINKLET_NODE_STATE_DIR",
            default_value = "/var/lib/linklet/node"
        )]
        state_dir: PathBuf,
    },
    /// Print only public identity metadata, never PEMs, keys, or tunnel-health claims.
    Inspect {
        #[arg(
            long,
            env = "LINKLET_NODE_STATE_DIR",
            default_value = "/var/lib/linklet/node"
        )]
        state_dir: PathBuf,
    },
    /// No mutation, credentials, or tunnel-health claims.
    Diagnose,
    /// Validate a snapshot and print a visibly simulated nft batch on any platform.
    Render {
        #[arg(long)]
        snapshot: PathBuf,
        #[arg(long)]
        organization_id: String,
        #[arg(long)]
        worker_id: String,
        #[arg(long, value_enum, default_value = "routed")]
        forwarding_mode: ForwardingMode,
        #[arg(long)]
        egress_interface: Option<String>,
    },
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter("linklet_node=info")
        .without_time()
        .init();
    match execute(Cli::parse()).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", error);
            std::process::ExitCode::FAILURE
        }
    }
}

async fn execute(cli: Cli) -> Result {
    match cli.command {
        Operation::Diagnose => {
            let supported = cfg!(target_os = "linux");
            let tools = supported && NativeExecutor::discover().is_ok();
            println!(
                "{}",
                serde_json::json!({"platform":std::env::consts::OS,"supported":supported,"tools_available":tools,"native_verified":false,"applied_revision":0,"error_code":if supported { None } else { Some("unsupported_platform") }})
            );
        }
        Operation::Render {
            snapshot,
            organization_id,
            worker_id,
            forwarding_mode,
            egress_interface,
        } => {
            let bytes = std::fs::read(snapshot).map_err(|_| NodeError::Storage)?;
            if bytes.len() > 4 * 1024 * 1024 {
                return Err(NodeError::InvalidResponse);
            }
            let state: DesiredState =
                serde_json::from_slice(&bytes).map_err(|_| NodeError::InvalidResponse)?;
            let scope = WorkerScope {
                organization_id,
                worker_id,
            };
            let policy = NetworkPolicy {
                forwarding_mode,
                egress_interface,
            };
            validate_desired_state(&state, &scope, Utc::now())?;
            validate_initial_worker_adapter(&state)?;
            let batch = render_nft(
                Some(&state),
                &slots_for(&state, &[])?,
                &policy,
                &scope,
                Utc::now(),
                false,
            )?;
            println!(
                "{}",
                serde_json::json!({"simulation":true,"applied_revision":0,"desired_revision":state.revision,"nft_batch":batch})
            );
        }
        Operation::Enroll {
            control_plane_url,
            name,
            state_dir,
            token_stdin,
            enrollment_ca,
            insecure_loopback_dev,
        } => {
            if !token_stdin {
                return Err(NodeError::InvalidToken);
            }
            let store = ProtectedStore::open(&state_dir)?;
            let ca = enrollment_ca
                .map(std::fs::read)
                .transpose()
                .map_err(|_| NodeError::Storage)?;
            let mut bytes = Zeroizing::new(Vec::new());
            std::io::stdin()
                .take(514)
                .read_to_end(&mut bytes)
                .map_err(|_| NodeError::InvalidToken)?;
            let token = Zeroizing::new(
                std::str::from_utf8(&bytes)
                    .map_err(|_| NodeError::InvalidToken)?
                    .trim_end_matches(['\r', '\n'])
                    .to_owned(),
            );
            let credentials = enroll(
                &store,
                &control_plane_url,
                &name,
                token,
                ca.as_deref(),
                insecure_loopback_dev,
            )
            .await?;
            println!(
                "{}",
                serde_json::json!({"enrolled":true,"worker_id":credentials.worker_id,"organization_id":credentials.organization_id,"applied_revision":0})
            );
        }
        Operation::Rotate { state_dir } => {
            let store = ProtectedStore::open(&state_dir)?;
            let old: Credentials = store
                .read_json("identity.json")?
                .ok_or(NodeError::InvalidConfiguration)?;
            let replacement = rotate_credentials(&store, &old).await?;
            println!(
                "{}",
                serde_json::json!({"rotated":true,"worker_id":replacement.worker_id})
            );
        }
        Operation::Inspect { state_dir } => {
            if !state_dir.is_absolute() {
                return Err(NodeError::InvalidConfiguration);
            }
            let credentials = match std::fs::symlink_metadata(&state_dir) {
                Ok(_) => {
                    let store = ProtectedStore::open(&state_dir)?;
                    let credentials = store.read_json::<Credentials>("identity.json")?;
                    if credentials.is_none()
                        && (store.read_private("desired-state.json")?.is_some()
                            || store.read_private("apply-journal.json")?.is_some()
                            || store.read_private("rotation-pending.json")?.is_some()
                            || std::fs::read_dir(&state_dir)
                                .map_err(|_| NodeError::Storage)?
                                .any(|entry| {
                                    entry.ok().is_none_or(|entry| {
                                        entry.file_name().to_str().is_some_and(|name| {
                                            (name.starts_with("vpn-") && name.ends_with(".key"))
                                                || (name.starts_with("sync-")
                                                    && name.ends_with(".conf"))
                                        })
                                    })
                                }))
                    {
                        return Err(NodeError::InvalidRestartState);
                    }
                    credentials
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(_) => return Err(NodeError::Storage),
            };
            let metadata = if let Some(credentials) = credentials {
                linklet_core::validate_id(&credentials.worker_id)?;
                linklet_core::validate_id(&credentials.organization_id)?;
                let expires_at = credentials.expires_at()?;
                // Expired identities remain inspectable for explicit recovery, not reuse.
                if expires_at > Utc::now() {
                    credentials.validate()?;
                }
                serde_json::json!({
                    "worker_id": credentials.worker_id,
                    "organization_id": credentials.organization_id,
                    "certificate_expires_at": expires_at,
                })
            } else {
                serde_json::json!({
                    "worker_id": null,
                    "organization_id": null,
                    "certificate_expires_at": null,
                })
            };
            println!("{metadata}");
        }
        Operation::Run {
            state_dir,
            forwarding_mode,
            egress_interface,
            worker_url,
            heartbeat_seconds,
            dry_run,
        } => {
            if let Some(url) = &worker_url {
                linklet_node::transport::validate_remote_url(url, false)?;
            }
            if !dry_run {
                linklet_node::require_linux()?;
            }
            let store = ProtectedStore::open(&state_dir)?;
            let mut credentials: Credentials = store
                .read_json("identity.json")?
                .ok_or(NodeError::InvalidConfiguration)?;
            if let Some(url) = worker_url {
                credentials.worker_url = url;
            }
            if store.read_private("rotation-pending.json")?.is_some() {
                credentials = rotate_credentials(&store, &credentials).await?;
            }
            credentials.validate()?;
            let policy = NetworkPolicy {
                forwarding_mode,
                egress_interface,
            };
            policy.validate()?;
            if dry_run {
                return simulation_loop(credentials, policy, heartbeat_seconds).await;
            }
            NativeExecutor::check_root()?;
            let mut engine = Reconciler::open(
                NativeExecutor::discover()?,
                store.clone(),
                credentials.scope(),
                policy,
            )?;
            engine.restore(Utc::now())?;
            production_loop(store, credentials, engine, heartbeat_seconds).await?;
        }
    }
    Ok(())
}

type Engine = Reconciler<NativeExecutor, ProtectedStore>;

async fn while_leased<T>(
    future: impl Future<Output = Result<T>>,
    engine: &mut Engine,
    timer: &mut tokio::time::Interval,
) -> Result<Option<T>> {
    tokio::pin!(future);
    loop {
        tokio::select! {
            result = &mut future => return result.map(Some),
            _ = timer.tick() => {
                if let Err(error) = engine.expire(Utc::now()) { tracing::error!(error_code = error.code(), "lease_cleanup_failed"); }
            }
            _ = tokio::signal::ctrl_c() => return Ok(None),
        }
    }
}

async fn production_loop(
    store: ProtectedStore,
    mut credentials: Credentials,
    mut engine: Engine,
    heartbeat_seconds: u64,
) -> Result {
    let mut client = ControlClient::new(&credentials)?;
    let mut attempts = 0;
    let mut timer = tokio::time::interval(Duration::from_secs(1));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if credentials.expires_at()? - Utc::now() < chrono::Duration::minutes(5)
            || store.read_private("rotation-pending.json")?.is_some()
        {
            match while_leased(
                rotate_credentials(&store, &credentials),
                &mut engine,
                &mut timer,
            )
            .await
            {
                Ok(Some(replacement)) => {
                    client = ControlClient::new(&replacement)?;
                    credentials = replacement;
                }
                Ok(None) => break,
                Err(error) => {
                    engine.error_code = Some(error.code());
                    tracing::warn!(error_code = error.code(), "certificate_rotation_pending");
                }
            }
        }
        let heartbeat = WorkerHeartbeat {
            worker_id: credentials.worker_id.clone(),
            version: env!("CARGO_PKG_VERSION").into(),
            capabilities: vec![
                "linux_kernel_wireguard".into(),
                "nftables_timeout_leases".into(),
                "ipv4_private_resources".into(),
                "per_gateway_policy_routing".into(),
            ],
            applied_revision: engine.applied_revision(),
            gateway_status: engine.gateway_status(),
            error_code: engine.error_code.map(str::to_owned),
        };
        let request = async {
            if attempts > 0 {
                client.desired_state().await
            } else {
                client.heartbeat(&heartbeat).await
            }
        };
        let result = while_leased(request, &mut engine, &mut timer).await;
        let succeeded = match result {
            Ok(Some(state)) => match engine.reconcile(state, Utc::now()) {
                Ok(revision) => {
                    tracing::info!(applied_revision = revision, "desired_state_applied");
                    true
                }
                Err(error) => {
                    tracing::error!(
                        error_code = error.code(),
                        applied_revision = engine.applied_revision(),
                        "desired_state_not_applied"
                    );
                    false
                }
            },
            Ok(None) => break,
            Err(error) => {
                tracing::warn!(error_code = error.code(), "outbound_control_unavailable");
                false
            }
        };
        let delay = if succeeded {
            attempts = 0;
            Duration::from_secs(heartbeat_seconds)
        } else {
            let delay = backoff(attempts, rand::thread_rng().r#gen());
            attempts = attempts.saturating_add(1);
            delay
        };
        let wait = async {
            tokio::time::sleep(delay).await;
            Ok(())
        };
        if while_leased(wait, &mut engine, &mut timer).await?.is_none() {
            break;
        }
    }
    engine.shutdown(Utc::now())
}

async fn simulation_loop(
    credentials: Credentials,
    policy: NetworkPolicy,
    heartbeat_seconds: u64,
) -> Result {
    tracing::warn!(
        simulation = true,
        applied_revision = 0,
        "simulation_never_provisions_or_acknowledges"
    );
    let client = ControlClient::new(&credentials)?;
    let mut observed: Option<RevisionRecord> = None;
    let mut attempts = 0;
    loop {
        let heartbeat = WorkerHeartbeat {
            worker_id: credentials.worker_id.clone(),
            version: env!("CARGO_PKG_VERSION").into(),
            capabilities: vec!["simulation".into()],
            applied_revision: 0,
            gateway_status: vec![],
            error_code: Some("simulation".into()),
        };
        let response = tokio::select! {
            result = client.heartbeat(&heartbeat) => result,
            _ = tokio::signal::ctrl_c() => return Ok(()),
        };
        let valid = response.and_then(|state| {
            validate_desired_state(&state, &credentials.scope(), Utc::now())?;
            validate_initial_worker_adapter(&state)?;
            let hash = semantic_desired_hash(&state)?;
            check_revision(observed.as_ref(), state.revision, hash)?;
            render_nft(
                Some(&state),
                &slots_for(&state, &[])?,
                &policy,
                &credentials.scope(),
                Utc::now(),
                false,
            )?;
            observed = Some(RevisionRecord {
                revision: state.revision,
                semantic_hash: hash,
            });
            tracing::info!(
                simulation = true,
                desired_revision = state.revision,
                applied_revision = 0,
                "snapshot_simulated_only"
            );
            Ok(())
        });
        let delay = if valid.is_ok() {
            attempts = 0;
            Duration::from_secs(heartbeat_seconds)
        } else {
            let delay = backoff(attempts, rand::thread_rng().r#gen());
            attempts = attempts.saturating_add(1);
            delay
        };
        if let Err(error) = valid {
            tracing::warn!(
                error_code = error.code(),
                simulation = true,
                "snapshot_not_simulated"
            );
        }
        tokio::select! { _ = tokio::time::sleep(delay) => {}, _ = tokio::signal::ctrl_c() => return Ok(()) }
    }
}
