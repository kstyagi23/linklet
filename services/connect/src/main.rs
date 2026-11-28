use std::{collections::BTreeMap, path::PathBuf, sync::Arc, time::Duration};

use clap::{Args, Parser, Subcommand};
use linklet_connect::{
    ConnectError, Result,
    adapter::{DirectNetworks, DryRunAdapter, NativeAdapter, NetworkAdapter},
    backend::{HttpBackend, ipc_client},
    command::{SystemExecutor, Tool},
    config::{BackendConfig, IPC_ADDRESS, Platform, ServiceConfig, default_token_path},
    ipc,
    model::{Diagnostics, Status},
    service::Service,
    store::{ProtectedStore, read_ipc_token, read_public_file, reject_links},
    tls,
};
use tokio::sync::watch;
use url::Url;

#[derive(Parser)]
#[command(
    name = "linklet-connect-service",
    version,
    about = "Independent Linklet Connect authorization and native networking service"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Run(RunArgs),
    #[cfg(windows)]
    Service(RunArgs),
    Status(IpcArgs),
    Diagnostics(IpcArgs),
}

#[derive(Args)]
struct RunArgs {
    #[arg(long, env = "LINKLET_SERVER_URL")]
    server_url: Url,
    #[arg(long, env = "LINKLET_TRUSTED_CA")]
    trusted_ca: Option<PathBuf>,
    #[arg(long, env = "LINKLET_SIGNING_PUBLIC_KEY_FILE")]
    signing_public_key_file: PathBuf,
    #[arg(long, env = "LINKLET_SIGNING_KEY_ID")]
    signing_key_id: String,
    #[arg(long, env = "LINKLET_STATE_DIR")]
    state_dir: Option<PathBuf>,
    #[arg(long, env = "LINKLET_IPC_TOKEN_FILE")]
    ipc_token_file: Option<PathBuf>,
    #[arg(
        long,
        env = "LINKLET_IPC_OWNER",
        help = "Designated desktop user's numeric UID on Unix or SID on Windows"
    )]
    owner: Option<String>,
    #[arg(long, conflicts_with = "enable_native")]
    dry_run: bool,
    #[arg(
        long,
        help = "Administrator opt-in to unverified native platform networking"
    )]
    enable_native: bool,
    #[arg(
        long,
        requires = "dry_run",
        help = "Development only: allow literal-loopback control-plane HTTP"
    )]
    insecure_loopback: bool,
    #[arg(long)]
    wg_path: Option<PathBuf>,
    #[arg(long)]
    ip_path: Option<PathBuf>,
    #[arg(long)]
    wireguard_go_path: Option<PathBuf>,
}

#[derive(Args)]
struct IpcArgs {
    #[arg(long, env = "LINKLET_IPC_TOKEN_FILE")]
    ipc_token_file: Option<PathBuf>,
    #[arg(long, env = "LINKLET_IPC_CA_FILE")]
    ipc_ca_file: Option<PathBuf>,
}

fn main() {
    let result = match Cli::parse().command {
        Commands::Run(args) => run_interactive(args),
        #[cfg(windows)]
        Commands::Service(_) => scm::dispatch(),
        Commands::Status(args) => runtime().and_then(|rt| rt.block_on(query(args, false))),
        Commands::Diagnostics(args) => runtime().and_then(|rt| rt.block_on(query(args, true))),
    };
    if let Err(error) = result {
        eprintln!("{}", error.safe().message);
        std::process::exit(1);
    }
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| ConnectError::new("configuration_invalid"))
}

fn run_interactive(args: RunArgs) -> Result<()> {
    runtime()?.block_on(async move {
        let (stop, receiver) = watch::channel(false);
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = stop.send(true);
            }
        });
        run_daemon(args, receiver, || {}).await
    })
}

async fn run_daemon(
    args: RunArgs,
    stop: watch::Receiver<bool>,
    on_ready: impl FnOnce() + Send + 'static,
) -> Result<()> {
    if !args.dry_run && !args.enable_native {
        return Err(ConnectError::new("native_disabled"));
    }
    if !args.dry_run
        && (args.state_dir.is_none() || args.owner.is_none() || args.ipc_token_file.is_none())
    {
        return Err(ConnectError::new("configuration_invalid"));
    }
    let token_path = args
        .ipc_token_file
        .map(Ok)
        .unwrap_or_else(default_token_path)?;
    let state_dir = args
        .state_dir
        .unwrap_or_else(|| token_path.parent().unwrap().join("service-state"));
    let store = Arc::new(ProtectedStore::open(
        state_dir,
        token_path,
        args.owner,
        !args.dry_run,
    )?);
    if !args.dry_run {
        trusted_configuration(&args.signing_public_key_file)?;
        if let Some(ca) = &args.trusted_ca {
            trusted_configuration(ca)?;
        }
    }
    let platform = Platform::current()?;
    let backend_config = BackendConfig {
        server_url: args.server_url,
        trusted_ca: args.trusted_ca,
        insecure_loopback: args.insecure_loopback,
        signing_public_key: read_public_file(&args.signing_public_key_file)?,
        signing_key_id: args.signing_key_id,
    };
    backend_config.validate(args.dry_run)?;
    let mut overrides = BTreeMap::new();
    if let Some(path) = args.wg_path {
        overrides.insert(Tool::Wg, path);
    }
    if let Some(path) = args.ip_path {
        overrides.insert(Tool::Ip, path);
    }
    if let Some(path) = args.wireguard_go_path {
        overrides.insert(Tool::WireguardGo, path);
    }
    let executor = Arc::new(SystemExecutor::discover(
        platform,
        store.private_dir().to_path_buf(),
        !args.dry_run,
        overrides,
    )?);
    let wireguard_go = executor
        .tool_path(Tool::WireguardGo)
        .map(std::path::Path::to_path_buf);
    let wireguard = executor
        .tool_path(Tool::Wireguard)
        .map(std::path::Path::to_path_buf);
    let adapter: Arc<dyn NetworkAdapter> = if args.dry_run {
        Arc::new(DryRunAdapter::new(Some(NativeAdapter::new(
            platform,
            executor.clone(),
            store.clone(),
            wireguard_go,
            wireguard,
        ))))
    } else {
        Arc::new(NativeAdapter::new(
            platform,
            executor.clone(),
            store.clone(),
            wireguard_go,
            wireguard,
        ))
    };
    let config = ServiceConfig {
        backend: backend_config.clone(),
        platform,
        simulation: args.dry_run,
        provisioning_timeout: Duration::from_secs(30),
        poll_interval: Duration::from_millis(500),
        monitor_interval: Duration::from_millis(500),
        renewal_margin: Duration::from_secs(15),
    };
    let backend = Arc::new(HttpBackend::new(backend_config, args.dry_run)?);
    let networks = Arc::new(DirectNetworks::new(platform, store.clone()));
    let listener = tokio::net::TcpListener::bind(IPC_ADDRESS)
        .await
        .map_err(|_| ConnectError::new("busy"))?;
    let server_tls = tls::initialize(&store)?;
    let token = store.rotate_ipc_token()?;
    let service = Service::new(config, backend, adapter, networks, executor, store).await?;
    let router = ipc::router(service.clone(), token)?;
    let monitors = service.start_monitors();
    on_ready();
    let result = tls::serve(listener, router, server_tls, stop).await;
    let cleanup = service.shutdown().await;
    for task in monitors {
        task.abort();
        let _ = task.await;
    }
    result?;
    cleanup
}

fn trusted_configuration(path: &std::path::Path) -> Result<()> {
    reject_links(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        for path in path.ancestors() {
            let metadata =
                std::fs::metadata(path).map_err(|_| ConnectError::new("unsafe_permissions"))?;
            if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                return Err(ConnectError::new("unsafe_permissions"));
            }
        }
    }
    #[cfg(windows)]
    {
        for path in path.ancestors() {
            if linklet_connect::store::is_windows_shared_root(path) {
                break;
            }
            linklet_connect::store::validate_acl(path, "S-1-5-18", true)?;
        }
    }
    Ok(())
}

async fn query(args: IpcArgs, diagnostics: bool) -> Result<()> {
    let path = args
        .ipc_token_file
        .map(Ok)
        .unwrap_or_else(default_token_path)?;
    let token = read_ipc_token(&path)?;
    let ca = args
        .ipc_ca_file
        .unwrap_or_else(|| path.parent().unwrap().join("ipc-ca.pem"));
    let client = ipc_client(&ca)?;
    let response = if diagnostics {
        client
            .post(format!("https://{IPC_ADDRESS}/ipc/v1/diagnostics"))
            .bearer_auth(token.expose())
            .json(&serde_json::json!({}))
            .send()
            .await
    } else {
        client
            .get(format!("https://{IPC_ADDRESS}/ipc/v1/status"))
            .bearer_auth(token.expose())
            .send()
            .await
    }
    .map_err(|_| ConnectError::new("backend_unavailable"))?;
    if !response.status().is_success() {
        return Err(ConnectError::new("unauthorized"));
    }
    if diagnostics {
        let value: Diagnostics = response
            .json()
            .await
            .map_err(|_| ConnectError::new("backend_invalid"))?;
        println!(
            "{}",
            serde_json::to_string_pretty(&value)
                .map_err(|_| ConnectError::new("backend_invalid"))?
        );
    } else {
        let value: Status = response
            .json()
            .await
            .map_err(|_| ConnectError::new("backend_invalid"))?;
        println!(
            "{}",
            serde_json::to_string_pretty(&value)
                .map_err(|_| ConnectError::new("backend_invalid"))?
        );
    }
    Ok(())
}

#[cfg(windows)]
mod scm {
    use super::*;
    use std::ffi::OsString;
    use windows_service::{
        define_windows_service,
        service::{
            ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
            ServiceType,
        },
        service_control_handler::{self, ServiceControlHandlerResult},
        service_dispatcher,
    };

    const NAME: &str = "LinkletConnectService";
    define_windows_service!(ffi_service_main, service_main);

    pub fn dispatch() -> Result<()> {
        service_dispatcher::start(NAME, ffi_service_main)
            .map_err(|_| ConnectError::new("configuration_invalid"))
    }

    fn status(state: ServiceState, failed: bool) -> ServiceStatus {
        ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: if failed {
                ServiceExitCode::ServiceSpecific(1)
            } else {
                ServiceExitCode::Win32(0)
            },
            checkpoint: if state == ServiceState::StartPending {
                1
            } else {
                0
            },
            wait_hint: Duration::from_secs(30),
            process_id: None,
        }
    }

    fn service_main(_arguments: Vec<OsString>) {
        let (stop, receiver) = watch::channel(false);
        let Ok(handle) = service_control_handler::register(NAME, move |control| match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = stop.send(true);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }) else {
            return;
        };
        let _ = handle.set_service_status(status(ServiceState::StartPending, false));
        let result = (|| {
            let Commands::Service(args) = Cli::try_parse()
                .map_err(|_| ConnectError::new("configuration_invalid"))?
                .command
            else {
                return Err(ConnectError::new("configuration_invalid"));
            };
            let ready_handle = handle;
            runtime()?.block_on(run_daemon(args, receiver, move || {
                let _ = ready_handle.set_service_status(status(ServiceState::Running, false));
            }))
        })();
        let _ = handle.set_service_status(status(ServiceState::Stopped, result.is_err()));
    }
}
