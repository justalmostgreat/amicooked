//! Passive observations only. Use fixed OS binaries and immediately discard raw command lines.
use crate::inventory::Str;
#[cfg(any(target_os = "macos", test))]
use crate::inventory::filename;
use serde::Serialize;
#[cfg(any(target_os = "macos", test))]
use std::net::IpAddr;
use std::{
    collections::{BTreeSet, HashMap},
    path::{Path, PathBuf},
};
#[cfg(target_os = "macos")]
use std::{
    io::{self, Read},
    process::{Command, Stdio},
    thread,
    time::Duration,
};
#[cfg(target_os = "macos")]
use wait_timeout::ChildExt;

#[derive(Clone, Debug, Serialize, Eq, PartialEq, Ord, PartialOrd)]
pub struct Listener {
    pub scope: Str,
    pub port: u16,
}
#[derive(Clone, Debug, Serialize)]
pub struct Process {
    pub pid: u32,
    pub process: String,
    pub tool: Str,
    pub proof: Str,
    pub executable_version: Option<String>,
    pub network: Str,
    pub listeners: Vec<Listener>,
}
impl Process {
    pub fn direct(&self) -> bool {
        !matches!(self.proof, "owner" | "environment")
    }
}
pub fn network_rank(scope: &str) -> usize {
    ["network", "unknown", "loopback", "none"]
        .iter()
        .position(|k| *k == scope)
        .unwrap_or(4)
}
#[cfg(any(target_os = "macos", test))]
fn binding(addr: &str) -> (Str, u16) {
    let Some((host, port)) = addr.rsplit_once(':') else {
        return ("unknown", 0);
    };
    let Ok(p) = port.parse::<u16>() else {
        return ("unknown", 0);
    };
    if p == 0 {
        return ("unknown", 0);
    }
    if host == "*" {
        return ("network", p);
    }
    let host = host
        .trim_matches(['[', ']'])
        .split('%')
        .next()
        .unwrap_or_default();
    match host.parse::<IpAddr>() {
        Ok(ip) if ip.to_canonical().is_loopback() => ("loopback", p),
        Ok(_) => ("network", p),
        Err(_) => ("unknown", 0),
    }
}

#[cfg(target_os = "macos")]
fn run(program: &str, args: &[&str]) -> io::Result<Vec<u8>> {
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let read = thread::spawn(move || {
        let mut data = Vec::new();
        stdout.take(64_000_001).read_to_end(&mut data)?;
        io::Result::Ok(data)
    });
    let errors = thread::spawn(move || {
        let mut warnings = vec![];
        stderr.take(64_001).read_to_end(&mut warnings).unwrap_or(1)
    });
    let success = match child.wait_timeout(Duration::from_secs(12)) {
        Ok(Some(status)) => status.success(),
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            false
        }
    };
    let data = read
        .join()
        .map_err(|_| io::Error::other("Reader failed"))??;
    if !success || errors.join().unwrap_or(1) > 0 || data.is_empty() || data.len() > 64_000_000 {
        return Err(io::Error::other("Process data unavailable"));
    }
    Ok(data)
}
#[cfg(target_os = "macos")]
fn known_tool(s: &str) -> Str {
    if s.contains("@playwright/mcp") || s.contains("playwright-mcp") {
        return "Playwright MCP";
    }
    if s.contains("/zen-mcp-server/server.py") {
        return "Zen MCP";
    }
    if s.contains("/local-proxy/server.js") {
        return "local proxy";
    }
    if [
        "/mcp_entry.js",
        "/mcp_server.js",
        "/mcp-entry.js",
        "/mcp-server.js",
        "/mcp-server.mjs",
        "/mcp-server.cjs",
    ]
    .iter()
    .any(|suffix| s.contains(suffix))
    {
        return "MCP helper";
    }
    ""
}

#[derive(Default)]
pub struct Snapshot {
    pub mapped: HashMap<PathBuf, HashMap<u32, u64>>,
    pub environments: HashMap<PathBuf, BTreeSet<u32>>,
    pub names: HashMap<u32, String>,
    pub labels: HashMap<u32, Str>,
    pub executables: HashMap<u32, String>,
    pub versions: HashMap<u32, String>,
    listeners: HashMap<u32, BTreeSet<(Str, u16)>>,
    pub files_ok: bool,
    pub tcp_ok: bool,
    pub labels_ok: bool,
}
impl Snapshot {
    #[cfg(not(target_os = "macos"))]
    pub fn capture() -> Self {
        Self::default()
    }
    #[cfg(target_os = "macos")]
    pub fn capture() -> Self {
        // SAFETY: getuid has no arguments and returns the real uid of this process.
        let uid = unsafe { libc::getuid() }.to_string();
        let mut out = Self::default();
        // Query the same user in parallel to narrow the time gap between the two snapshots.
        let (files, tcp) = thread::scope(|scope| {
            let tcp = scope.spawn(|| {
                run(
                    "/usr/sbin/lsof",
                    &[
                        "-nP",
                        "-w",
                        "-a",
                        "-u",
                        &uid,
                        "-iTCP",
                        "-sTCP:LISTEN",
                        "-F0pfn",
                    ],
                )
            });
            let files = run(
                "/usr/sbin/lsof",
                &["-nP", "-w", "-a", "-u", &uid, "-d", "txt,cwd", "-F0pcfni"],
            );
            (files, tcp.join().ok().and_then(Result::ok))
        });
        let Ok(files) = files else { return out };
        out.fields(&files, false);
        drop(files);
        if let Some(tcp) = tcp {
            out.fields(&tcp, true);
        }
        out.labels_ok = out.label_helpers().is_ok();
        out
    }
    #[cfg(any(target_os = "macos", test))]
    pub fn fields(&mut self, bytes: &[u8], tcp: bool) {
        let body = String::from_utf8_lossy(bytes);
        let mut pid = 0;
        let mut command = "";
        for row in body.split("\0\n") {
            let (mut fd, mut name, mut inode) = ("", "", 0);
            for field in row.split('\0').filter(|s| !s.is_empty()) {
                let Some(value) = field.get(1..) else {
                    continue;
                };
                match field.as_bytes()[0] {
                    b'p' => {
                        pid = value.parse::<u32>().unwrap_or(0);
                        command = ""
                    }
                    b'c' => command = value,
                    b'f' => fd = value,
                    b'n' => name = value,
                    b'i' => inode = value.parse::<u64>().unwrap_or(0),
                    _ => {}
                }
            }
            if pid == 0 || name.is_empty() {
                continue;
            }
            if tcp {
                self.tcp_ok = true;
                if self.names.contains_key(&pid) {
                    self.listeners.entry(pid).or_default().insert(binding(name));
                }
                continue;
            }
            if !name.starts_with('/') || pid == std::process::id() {
                continue;
            }
            if fd == "cwd" && name.ends_with("/local-proxy") {
                self.labels.insert(pid, "local proxy");
            }
            if fd != "txt" {
                continue;
            }
            self.files_ok = true;
            let cellar = name.contains("/Cellar/");
            let py = name.split_once("/site-packages/");
            if !cellar && py.is_none() && !name.contains("/node_modules/") {
                continue;
            }
            self.names
                .entry(pid)
                .or_insert_with(|| safe_command(command));
            self.mapped
                .entry(name.into())
                .or_default()
                .insert(pid, inode);
            if let Some((root, _)) = py {
                self.environments
                    .entry(Path::new(root).join("site-packages"))
                    .or_default()
                    .insert(pid);
            }
            if cellar && name.contains("/bin/") && !name.contains("/node_modules/") {
                self.executables
                    .insert(pid, filename(Path::new(name)).to_owned());
            }
        }
    }
    #[cfg(target_os = "macos")]
    fn label_helpers(&mut self) -> io::Result<()> {
        let ids: Vec<u32> = self
            .names
            .iter()
            .filter(|(pid, n)| {
                let lower = n.to_ascii_lowercase();
                ["python", "node", "npm", "npx"]
                    .iter()
                    .any(|p| lower.starts_with(p))
                    || self.executables.get(pid).is_some_and(|n| n == "node")
            })
            .map(|(pid, _)| *pid)
            .collect();
        for group in ids.chunks(100) {
            let query = group
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let raw = run("/bin/ps", &["-ww", "-p", &query, "-o", "pid=,command="])?;
            for line in String::from_utf8_lossy(&raw).lines() {
                if let Some((id, args)) = line.trim().split_once(' ')
                    && let Ok(pid) = id.parse::<u32>()
                    && group.contains(&pid)
                {
                    let tool = known_tool(args);
                    if !tool.is_empty() {
                        self.labels.insert(pid, tool);
                    }
                }
            }
        }
        Ok(())
    }
    pub fn exact(&self, path: &Path) -> Vec<u32> {
        let Some(pids) = self.mapped.get(path) else {
            return vec![];
        };
        let Ok(meta) = path.metadata() else {
            return vec![];
        };
        pids.iter()
            .filter_map(|(&pid, &inode)| (inode != 0 && identity(&meta) == inode).then_some(pid))
            .collect()
    }
    pub fn describe(&self, pid: u32, proof: Str) -> Process {
        let pairs = self
            .listeners
            .get(&pid)
            .filter(|_| self.tcp_ok)
            .into_iter()
            .flatten();
        let network = pairs
            .clone()
            .map(|p| p.0)
            .min_by_key(|s| network_rank(s))
            .unwrap_or(if self.tcp_ok { "none" } else { "unknown" });
        let listeners = pairs
            .filter(|p| p.1 > 0)
            .map(|&(scope, port)| Listener { scope, port })
            .collect();
        let process = self
            .executables
            .get(&pid)
            .or_else(|| self.names.get(&pid))
            .map(|s| safe_command(s))
            .unwrap_or_else(|| "process".into());
        Process {
            pid,
            process,
            executable_version: self.versions.get(&pid).cloned(),
            tool: self.labels.get(&pid).copied().unwrap_or(""),
            proof,
            network,
            listeners,
        }
    }
}
pub fn identity(meta: &std::fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.last_write_time().wrapping_add(meta.file_size()).max(1)
    }
}
fn safe_command(s: &str) -> String {
    if !s.is_empty()
        && s.len() <= 48
        && s.chars()
            .all(|c| c.is_alphanumeric() || "_.+ -".contains(c))
    {
        s.into()
    } else {
        "process".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn endpoints() {
        for s in ["127.0.0.1:8080", "[::ffff:127.0.0.1]:8080", "[::1]:8080"] {
            assert_eq!(binding(s), ("loopback", 8080))
        }
        for s in ["*:9000", "0.0.0.0:9000", "[::]:9000"] {
            assert_eq!(binding(s), ("network", 9000))
        }
        assert_eq!(binding("bad"), ("unknown", 0));
    }
    #[test]
    fn same_pid_only() {
        let mut s = Snapshot::default();
        s.fields(
            b"p199999\0cnode\0\nftxt\0i123\0n/a/Cellar/node/1/bin/node\0\n",
            false,
        );
        s.fields(
            b"p199998\0\nf19\0n*:8080\0\np199999\0\nf11\0n127.0.0.1:3000\0\n",
            true,
        );
        assert_eq!(s.describe(199999, "library").network, "loopback");
        assert_eq!(s.describe(199999, "library").listeners.len(), 1)
    }
}
