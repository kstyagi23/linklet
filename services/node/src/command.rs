use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::{NodeError, Result};

const MAX_OUTPUT: u64 = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tool {
    Wg,
    Ip,
    Nft,
    Sysctl,
}

impl fmt::Display for Tool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Wg => "wg",
            Self::Ip => "ip",
            Self::Nft => "nft",
            Self::Sysctl => "sysctl",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolFailure {
    Unavailable,
    Spawn,
    Exit,
    Timeout,
    Output,
}

impl fmt::Display for ToolFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unavailable => "unavailable",
            Self::Spawn => "spawn_failed",
            Self::Exit => "failed",
            Self::Timeout => "timeout",
            Self::Output => "invalid_output",
        })
    }
}

/// No shell is involved. Secret input is deliberately not Debug or Clone.
pub struct CommandSpec {
    pub tool: Tool,
    pub args: Vec<String>,
    pub input: Option<Zeroizing<Vec<u8>>>,
    pub timeout: Duration,
}

impl CommandSpec {
    pub fn new(tool: Tool, args: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            tool,
            args: args.into_iter().map(Into::into).collect(),
            input: None,
            timeout: Duration::from_secs(5),
        }
    }

    pub fn input(mut self, input: impl Into<Vec<u8>>) -> Self {
        self.input = Some(Zeroizing::new(input.into()));
        self
    }
}

pub struct CommandOutput {
    pub stdout: Zeroizing<Vec<u8>>,
}

impl CommandOutput {
    pub fn text(&self) -> Result<&str> {
        std::str::from_utf8(&self.stdout).map_err(|_| NodeError::InvalidResponse)
    }
}

pub trait Executor {
    fn claim_namespace(&mut self, _scope: &linklet_core::WorkerScope) -> Result {
        Ok(())
    }
    fn execute(&mut self, command: CommandSpec) -> Result<CommandOutput>;
}

pub struct NativeExecutor {
    tools: BTreeMap<Tool, PathBuf>,
    namespace_lock: Option<crate::store::ProtectedStore>,
}

impl NativeExecutor {
    pub fn tool_path(&self, tool: Tool) -> Result<&std::path::Path> {
        self.tools
            .get(&tool)
            .map(PathBuf::as_path)
            .ok_or(NodeError::Tool {
                tool,
                reason: ToolFailure::Unavailable,
            })
    }

    pub fn discover() -> Result<Self> {
        crate::require_linux()?;
        let candidates: &[(Tool, &[&str])] = &[
            (Tool::Wg, &["/usr/bin/wg", "/usr/sbin/wg", "/bin/wg"]),
            (
                Tool::Ip,
                &["/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip", "/bin/ip"],
            ),
            (Tool::Nft, &["/usr/sbin/nft", "/usr/bin/nft", "/sbin/nft"]),
            (
                Tool::Sysctl,
                &["/usr/sbin/sysctl", "/sbin/sysctl", "/usr/bin/sysctl"],
            ),
        ];
        let mut tools = BTreeMap::new();
        for (tool, paths) in candidates {
            let path = paths
                .iter()
                .find_map(|path| {
                    let path = std::fs::canonicalize(path).ok()?;
                    let metadata = std::fs::metadata(&path).ok()?;
                    if !metadata.is_file() {
                        return None;
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        if metadata.uid() != 0
                            || metadata.mode() & 0o022 != 0
                            || metadata.mode() & 0o111 == 0
                        {
                            return None;
                        }
                        let mut parent = path.parent();
                        while let Some(directory) = parent {
                            let metadata = std::fs::metadata(directory).ok()?;
                            if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                                return None;
                            }
                            parent = directory.parent();
                        }
                    }
                    Some(path)
                })
                .ok_or(NodeError::Tool {
                    tool: *tool,
                    reason: ToolFailure::Unavailable,
                })?;
            tools.insert(*tool, path);
        }
        Ok(Self {
            tools,
            namespace_lock: None,
        })
    }

    pub fn check_root() -> Result {
        crate::require_linux()?;
        #[cfg(unix)]
        if unsafe { libc::geteuid() } != 0 {
            return Err(NodeError::InvalidConfiguration);
        }
        Ok(())
    }
}

impl Executor for NativeExecutor {
    fn claim_namespace(&mut self, _scope: &linklet_core::WorkerScope) -> Result {
        Self::check_root()?;
        if self.namespace_lock.is_none() {
            self.namespace_lock = Some(crate::store::lock_enforcement_namespace()?);
        }
        Ok(())
    }
    fn execute(&mut self, mut command: CommandSpec) -> Result<CommandOutput> {
        let failure = |reason| NodeError::Tool {
            tool: command.tool,
            reason,
        };
        let program = self
            .tools
            .get(&command.tool)
            .ok_or_else(|| failure(ToolFailure::Unavailable))?;
        let mut child = Command::new(program)
            .args(&command.args)
            .env_clear()
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .stdin(if command.input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            // Tools can print keys/configuration on failure. Never capture or propagate stderr.
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| failure(ToolFailure::Spawn))?;
        let output = child
            .stdout
            .take()
            .ok_or_else(|| failure(ToolFailure::Output))?;
        let reader = thread::spawn(move || {
            let mut bytes = Zeroizing::new(Vec::new());
            let result = output.take(MAX_OUTPUT + 1).read_to_end(&mut bytes);
            (result, bytes)
        });
        let writer = command.input.take().map(|input| {
            let pipe = child.stdin.take();
            thread::spawn(move || match pipe {
                Some(mut pipe) => pipe.write_all(&input),
                None => Err(std::io::ErrorKind::BrokenPipe.into()),
            })
        });
        let started = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) if started.elapsed() < command.timeout => {
                    thread::sleep(Duration::from_millis(10))
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(failure(ToolFailure::Timeout));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(failure(ToolFailure::Exit));
                }
            }
        };
        let (read_result, bytes) = reader.join().map_err(|_| failure(ToolFailure::Output))?;
        let wrote = writer
            .map(|writer| writer.join().is_ok_and(|result| result.is_ok()))
            .unwrap_or(true);
        let status = status?;
        if !status.success() {
            return Err(failure(ToolFailure::Exit));
        }
        if read_result.is_err() || !wrote || bytes.len() as u64 > MAX_OUTPUT {
            return Err(failure(ToolFailure::Output));
        }
        Ok(CommandOutput { stdout: bytes })
    }
}
