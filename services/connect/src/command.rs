use std::{
    collections::BTreeMap,
    ffi::OsString,
    fmt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
};
use zeroize::Zeroizing;

use crate::{ConnectError, Result, config::Platform, model::SecretString, store::reject_links};

const OUTPUT_LIMIT: u64 = 128 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tool {
    Wg,
    Wireguard,
    Ip,
    WireguardGo,
    Ifconfig,
    Route,
    Launchctl,
    Sc,
    PowerShell,
    Netstat,
}

pub struct CommandSpec {
    pub tool: Tool,
    pub args: Vec<OsString>,
    pub stdin: Option<SecretString>,
}

impl CommandSpec {
    pub fn new(tool: Tool, args: impl IntoIterator<Item = impl Into<OsString>>) -> Self {
        Self {
            tool,
            args: args.into_iter().map(Into::into).collect(),
            stdin: None,
        }
    }
}

impl fmt::Debug for CommandSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandSpec")
            .field("tool", &self.tool)
            .field("argument_count", &self.args.len())
            .field("stdin", &"[REDACTED]")
            .finish()
    }
}

pub struct CommandOutput {
    pub success: bool,
    pub stdout: Zeroizing<Vec<u8>>,
}

impl CommandOutput {
    pub fn text(&self) -> Result<&str> {
        std::str::from_utf8(&self.stdout).map_err(|_| ConnectError::new("diagnostics_unavailable"))
    }
}

impl fmt::Debug for CommandOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandOutput")
            .field("success", &self.success)
            .field("stdout", &"[REDACTED]")
            .finish()
    }
}

#[async_trait]
pub trait CommandExecutor: Send + Sync {
    async fn execute(&self, spec: CommandSpec) -> Result<CommandOutput>;
}

pub struct SystemExecutor {
    tools: BTreeMap<Tool, PathBuf>,
    workdir: PathBuf,
    timeout: Duration,
}

impl SystemExecutor {
    pub fn discover(
        platform: Platform,
        workdir: PathBuf,
        native: bool,
        overrides: BTreeMap<Tool, PathBuf>,
    ) -> Result<Self> {
        let candidates: Vec<(Tool, Vec<&str>)> = match platform {
            Platform::Windows => vec![
                (Tool::Wg, vec![r"C:\Program Files\WireGuard\wg.exe"]),
                (
                    Tool::Wireguard,
                    vec![r"C:\Program Files\WireGuard\wireguard.exe"],
                ),
                (Tool::Sc, vec![r"C:\Windows\System32\sc.exe"]),
                (
                    Tool::PowerShell,
                    vec![r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"],
                ),
            ],
            Platform::Linux => vec![
                (Tool::Wg, vec!["/usr/bin/wg"]),
                (Tool::Ip, vec!["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip"]),
            ],
            Platform::Macos => vec![
                (
                    Tool::Wg,
                    vec![
                        "/usr/local/libexec/linklet/wg",
                        "/opt/homebrew/bin/wg",
                        "/usr/local/bin/wg",
                    ],
                ),
                (
                    Tool::WireguardGo,
                    vec![
                        "/usr/local/libexec/linklet/wireguard-go",
                        "/opt/homebrew/bin/wireguard-go",
                        "/usr/local/bin/wireguard-go",
                    ],
                ),
                (Tool::Ifconfig, vec!["/sbin/ifconfig"]),
                (Tool::Route, vec!["/sbin/route"]),
                (Tool::Launchctl, vec!["/bin/launchctl"]),
                (Tool::Netstat, vec!["/usr/sbin/netstat"]),
            ],
        };
        let mut tools = BTreeMap::new();
        for (tool, candidates) in candidates {
            if !native && !matches!(tool, Tool::Wg | Tool::Ip | Tool::PowerShell | Tool::Netstat) {
                continue;
            }
            let path = overrides
                .get(&tool)
                .cloned()
                .or_else(|| candidates.iter().map(PathBuf::from).find(|p| p.is_file()))
                .ok_or_else(|| ConnectError::new("configuration_invalid"))?;
            let path =
                std::fs::canonicalize(path).map_err(|_| ConnectError::new("unsafe_permissions"))?;
            validate_executable(&path)?;
            tools.insert(tool, path);
        }
        Ok(Self {
            tools,
            workdir,
            timeout: Duration::from_secs(8),
        })
    }

    pub fn tool_path(&self, tool: Tool) -> Option<&Path> {
        self.tools.get(&tool).map(PathBuf::as_path)
    }
}

#[async_trait]
impl CommandExecutor for SystemExecutor {
    async fn execute(&self, spec: CommandSpec) -> Result<CommandOutput> {
        let path = self
            .tools
            .get(&spec.tool)
            .ok_or_else(|| ConnectError::new("configuration_invalid"))?;
        validate_executable(path)?;
        if spec.args.iter().any(|v| v.to_string_lossy().contains('\0')) {
            return Err(ConnectError::new("invalid_plan"));
        }
        let mut command = Command::new(path);
        command
            .args(&spec.args)
            .current_dir(&self.workdir)
            .kill_on_drop(true)
            .stdin(if spec.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear();
        #[cfg(windows)]
        command
            .env("SystemRoot", r"C:\Windows")
            .env("SystemDrive", "C:")
            .env("PATH", r"C:\Windows\System32")
            .creation_flags(0x0800_0000);
        #[cfg(unix)]
        command
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("HOME", "/")
            .env("LANG", "C");
        let mut child = command
            .spawn()
            .map_err(|_| ConnectError::new("apply_failed"))?;
        let result = tokio::time::timeout(self.timeout, async {
            if let Some(secret) = &spec.stdin {
                let mut stdin = child
                    .stdin
                    .take()
                    .ok_or_else(|| ConnectError::new("key_tool_failed"))?;
                stdin
                    .write_all(secret.expose().as_bytes())
                    .await
                    .map_err(|_| ConnectError::new("key_tool_failed"))?;
                stdin
                    .shutdown()
                    .await
                    .map_err(|_| ConnectError::new("key_tool_failed"))?;
            }
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| ConnectError::new("apply_failed"))?;
            let stderr = child
                .stderr
                .take()
                .ok_or_else(|| ConnectError::new("apply_failed"))?;
            let read_stdout = read_output(stdout);
            let read_stderr = read_output(stderr);
            let wait = async {
                child
                    .wait()
                    .await
                    .map_err(|_| ConnectError::new("apply_failed"))
            };
            let (stdout, _stderr, status) = tokio::try_join!(read_stdout, read_stderr, wait)?;
            Ok(CommandOutput {
                success: status.success(),
                stdout,
            })
        })
        .await
        .map_err(|_| ConnectError::new("apply_failed"))?;
        if result.is_err() {
            let _ = child.kill().await;
        }
        result
    }
}

async fn read_output(reader: impl tokio::io::AsyncRead + Unpin) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    reader
        .take(OUTPUT_LIMIT + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| ConnectError::new("apply_failed"))?;
    if bytes.len() as u64 > OUTPUT_LIMIT {
        return Err(ConnectError::new("apply_failed"));
    }
    Ok(bytes)
}

pub fn validate_executable(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(ConnectError::new("unsafe_permissions"));
    }
    // A distro's root-owned /sbin symlink is allowed only after canonicalization.
    let path = std::fs::canonicalize(path).map_err(|_| ConnectError::new("unsafe_permissions"))?;
    reject_links(&path)?;
    let metadata = std::fs::metadata(&path).map_err(|_| ConnectError::new("unsafe_permissions"))?;
    if !metadata.is_file() {
        return Err(ConnectError::new("unsafe_permissions"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 || metadata.mode() & 0o111 == 0 {
            return Err(ConnectError::new("unsafe_permissions"));
        }
        for parent in path.ancestors().skip(1) {
            let metadata =
                std::fs::metadata(parent).map_err(|_| ConnectError::new("unsafe_permissions"))?;
            if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                return Err(ConnectError::new("unsafe_permissions"));
            }
        }
    }
    #[cfg(windows)]
    {
        crate::store::validate_acl(&path, "S-1-5-18", true)?;
        for parent in path.ancestors().skip(1) {
            if crate::store::is_windows_shared_root(parent) {
                break;
            }
            crate::store::validate_acl(parent, "S-1-5-18", true)?;
        }
    }
    Ok(())
}

pub async fn generate_key(executor: &dyn CommandExecutor) -> Result<(SecretString, String)> {
    let output = executor
        .execute(CommandSpec::new(Tool::Wg, ["genkey"]))
        .await
        .map_err(|_| ConnectError::new("key_tool_failed"))?;
    if !output.success {
        return Err(ConnectError::new("key_tool_failed"));
    }
    let key = output
        .text()
        .map_err(|_| ConnectError::new("key_tool_failed"))?
        .trim();
    validate_wg_key(key)?;
    let private = SecretString::new(key.to_owned());
    let mut spec = CommandSpec::new(Tool::Wg, ["pubkey"]);
    spec.stdin = Some(SecretString::new(format!("{}\n", private.expose())));
    let output = executor
        .execute(spec)
        .await
        .map_err(|_| ConnectError::new("key_tool_failed"))?;
    if !output.success {
        return Err(ConnectError::new("key_tool_failed"));
    }
    let public = output
        .text()
        .map_err(|_| ConnectError::new("key_tool_failed"))?
        .trim();
    validate_wg_key(public)?;
    Ok((private, public.to_owned()))
}

pub fn validate_wg_key(key: &str) -> Result<()> {
    let decoded = Zeroizing::new(
        STANDARD
            .decode(key)
            .map_err(|_| ConnectError::new("key_tool_failed"))?,
    );
    if decoded.len() != 32
        || decoded.iter().all(|v| *v == 0)
        || STANDARD.encode(decoded.as_slice()) != key
    {
        return Err(ConnectError::new("key_tool_failed"));
    }
    Ok(())
}
