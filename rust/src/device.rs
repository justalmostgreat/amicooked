//! Device scope only. Attribute already mapped native files to the current user's
//! inspected npm/Python installs. Do not inspect code, arguments or process memory.
use crate::{
    inventory::{INSTALLED, Inventory, NPM, PYPI},
    processes::{Snapshot, identity},
};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
struct Evidence {
    roots: HashSet<PathBuf>,
    out: Snapshot,
    cutoff: Instant,
}
impl Evidence {
    fn relevant(&self, p: &Path) -> bool {
        p.extension()
            .is_some_and(|s| matches!(s.to_str(), Some("so" | "pyd" | "dll" | "node" | "dylib")))
            && p.ancestors().any(|root| self.roots.contains(root))
    }
    fn observe(&mut self, pid: u32, file: &Path, ino: Option<u64>) {
        if !self.relevant(file) || self.out.mapped.len() >= 8192 {
            return;
        }
        if crate::platform::redirected(file).unwrap_or(true) {
            return;
        }
        let Ok(info) = file.metadata() else { return };
        let key = identity(&info);
        if !info.is_file() || key == 0 || ino.is_some_and(|n| n != key) {
            return;
        }
        self.out
            .mapped
            .entry(file.into())
            .or_default()
            .insert(pid, key);
        for p in file.ancestors().filter(|d| d.ends_with("site-packages")) {
            self.out
                .environments
                .entry(p.into())
                .or_default()
                .insert(pid);
        }
    }
}
pub fn capture(inv: &Inventory) -> Snapshot {
    let roots = inv
        .sites
        .iter()
        .filter(|s| s.kind == INSTALLED)
        .filter_map(|s| match s.eco {
            NPM => s.path.parent(),
            PYPI => s.path.parent()?.parent(),
            _ => None,
        })
        .map(PathBuf::from)
        .collect::<HashSet<_>>();
    let mut state = Evidence {
        roots,
        out: Snapshot::default(),
        cutoff: Instant::now() + Duration::from_secs(3),
    };
    if state.roots.is_empty() {
        state.out.files_ok = true;
    } else {
        platform(&mut state);
    }
    state.out
}
#[cfg(target_os = "linux")]
fn platform(state: &mut Evidence) {
    use std::fs;
    use std::io::{BufRead, BufReader, Read};
    use std::os::unix::fs::MetadataExt;
    // SAFETY: getuid has no input pointers.
    let owner = unsafe { libc::getuid() };
    let Ok(all) = fs::read_dir("/proc") else {
        return;
    };
    state.out.files_ok = true;
    for entry in all.flatten() {
        if Instant::now() > state.cutoff {
            state.out.files_ok = false;
            break;
        }
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == std::process::id() || !entry.metadata().is_ok_and(|m| m.uid() == owner) {
            continue;
        }
        let Ok(f) = fs::File::open(entry.path().join("maps")) else {
            continue;
        };
        for line in BufReader::new(f.take(4_000_000))
            .lines()
            .map_while(Result::ok)
        {
            let Some((fields, file)) = line.split_once('/') else {
                continue;
            };
            let mut columns = fields.split_whitespace();
            if !columns.nth(1).is_some_and(|v| v.contains('x')) {
                continue;
            }
            let Some(ino) = columns.nth(2).and_then(|s| s.parse::<u64>().ok()) else {
                continue;
            };
            if file.contains("/site-packages/") || file.contains("/node_modules/") {
                state.observe(pid, Path::new(&format!("/{file}")), Some(ino));
            }
        }
    }
}
#[cfg(windows)]
fn platform(state: &mut Evidence) {
    use std::{ffi::OsString, mem::size_of, os::windows::ffi::OsStringExt, ptr};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE},
        Security::{EqualSid, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser},
        System::{Diagnostics::ToolHelp::*, Threading::*},
    };
    struct Guard(HANDLE);
    impl Drop for Guard {
        fn drop(&mut self) {
            // SAFETY: Guard only wraps successfully opened handles and owns them.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    fn owner(process: HANDLE, buf: &mut [usize; 128]) -> bool {
        let mut token = ptr::null_mut();
        // SAFETY: query-only access. GetTokenInformation receives the exact byte
        // length of a pointer-aligned, caller-owned buffer. All handles are closed.
        unsafe {
            if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let guard = Guard(token);
            let mut count = 0;
            GetTokenInformation(
                guard.0,
                TokenUser,
                buf.as_mut_ptr().cast(),
                std::mem::size_of_val(buf) as u32,
                &mut count,
            ) != 0
        }
    }
    // SAFETY: snapshots are read-only. Each buffer has the documented dwSize.
    // SID pointers remain valid inside their two live, unmodified output buffers.
    unsafe {
        let mut current = [0usize; 128];
        if !owner(GetCurrentProcess(), &mut current) {
            return;
        }
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return;
        }
        let all = Guard(h);
        let mut item = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut more = Process32FirstW(all.0, &mut item);
        state.out.files_ok = more != 0;
        while more != 0 {
            if Instant::now() > state.cutoff {
                state.out.files_ok = false;
                break;
            }
            let pid = item.th32ProcessID;
            more = Process32NextW(all.0, &mut item);
            if pid == 0 || pid == std::process::id() {
                continue;
            }
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                continue;
            }
            let process = Guard(h);
            let mut other = [0usize; 128];
            if !owner(process.0, &mut other)
                || EqualSid(
                    (*current.as_ptr().cast::<TOKEN_USER>()).User.Sid,
                    (*other.as_ptr().cast::<TOKEN_USER>()).User.Sid,
                ) == 0
            {
                continue;
            }
            let h = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
            if h == INVALID_HANDLE_VALUE {
                continue;
            }
            let modules = Guard(h);
            let mut m = MODULEENTRY32W {
                dwSize: size_of::<MODULEENTRY32W>() as u32,
                ..Default::default()
            };
            let mut available = Module32FirstW(modules.0, &mut m);
            while available != 0 {
                let len = m.szExePath.iter().position(|&v| v == 0).unwrap_or(0);
                let p = PathBuf::from(OsString::from_wide(&m.szExePath[..len]));
                let check = p.to_string_lossy().to_ascii_lowercase();
                if (check.contains("\\site-packages\\") || check.contains("\\node_modules\\"))
                    && crate::platform::local(&p).is_ok()
                    && !crate::platform::redirected(&p).unwrap_or(true)
                    && let Ok(full) = p.canonicalize()
                {
                    state.observe(pid, &full, None);
                }
                available = Module32NextW(modules.0, &mut m);
            }
        }
    }
}
