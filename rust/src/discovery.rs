//! Keep explicit project, agent-only, standard, and Mac scope boundaries separate.
use crate::inventory::{AGENT, CACHE, INSTALLED, Inventory, PROJECT, Str, filename};
use crate::processes::Snapshot;
use std::{
    collections::HashSet,
    fs, io,
    path::{Path, PathBuf},
};
const CONFIGS: [(Str, Str); 7] = [
    (
        "Claude Desktop",
        "Library/Application Support/Claude/claude_desktop_config.json",
    ),
    ("Claude Code", ".claude.json"),
    ("Cursor", ".cursor/mcp.json"),
    ("Windsurf", ".codeium/windsurf/mcp_config.json"),
    ("VS Code", "Library/Application Support/Code/User/mcp.json"),
    (
        "VS Code",
        "Library/Application Support/Code/User/settings.json",
    ),
    ("Codex", ".codex/config.toml"),
];
const PROJECT_CONFIGS: [(Str, Str); 4] = [
    ("Claude Code", ".mcp.json"),
    ("Cursor", ".cursor/mcp.json"),
    ("VS Code", ".vscode/mcp.json"),
    ("Codex", ".codex/config.toml"),
];
pub fn skip(n: &str) -> bool {
    n.starts_with('.')
        || matches!(
            n,
            "venv"
                | "node_modules"
                | "dist"
                | "vendor"
                | "__pycache__"
                | "target"
                | "build"
                | "Library"
        )
}
pub fn excluded(n: &str) -> bool {
    let lower = n.to_ascii_lowercase();
    matches!(lower.as_str(), "hermes" | "hermes.app") || lower.starts_with(".hermes")
}
impl Inventory {
    pub fn children(&mut self, root: &Path) -> Vec<PathBuf> {
        let mut children = vec![];
        let entries = || -> io::Result<_> {
            let meta = fs::symlink_metadata(root)?;
            if !meta.is_dir() || crate::platform::redirected(root)? {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            if !meta.is_dir() {
                return Err(io::ErrorKind::NotADirectory.into());
            }
            fs::read_dir(root)
        };
        match entries() {
            Ok(items) => {
                for item in items {
                    if let Ok(entry) = item
                        && !excluded(&entry.file_name().to_string_lossy())
                        && entry.file_type().is_ok_and(|ty| ty.is_dir())
                    {
                        children.push(entry.path())
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                self.issue(root, "Skipped a symbolic link.")
            }
            Err(_) => self.issue(root, "Folder could not be read."),
        }
        children
    }
    fn npm(&mut self, root: &Path, kind: Str, depth: usize) {
        if depth > 18 || self.seen.len() > 60000 {
            self.issue(root, "Reached the package scan limit.");
            return;
        }
        for child in self.children(root) {
            let name = filename(&child);
            if name.starts_with('.') {
                continue;
            }
            let packages = if name.starts_with('@') {
                self.children(&child)
            } else {
                vec![child]
            };
            for dir in packages {
                self.inspect(&dir.join("package.json"), kind, "");
                self.npm(&dir.join("node_modules"), kind, depth + 1)
            }
        }
    }
    pub fn site_packages(&mut self, root: &Path, kind: Str) {
        for info in self.children(root) {
            let n = filename(&info);
            if n.ends_with(".dist-info") {
                self.inspect(&info.join("METADATA"), kind, "")
            } else if n.ends_with(".egg-info") {
                self.inspect(&info.join("PKG-INFO"), kind, "")
            }
        }
    }
    pub fn python(&mut self, root: &Path, kind: Str) {
        for lib in [&root.join("lib"), root] {
            for sub in self.children(lib) {
                if filename(&sub).starts_with("python") {
                    self.site_packages(&sub.join("site-packages"), kind)
                }
            }
        }
        #[cfg(windows)]
        self.site_packages(&root.join("Lib/site-packages"), kind);
        self.site_packages(&root.join("site-packages"), kind)
    }
    fn defaults(&mut self) {
        let home = self.home.clone();
        for (agent, path) in CONFIGS {
            let mut directory = path.to_owned();
            if !cfg!(target_os = "macos") {
                directory = directory.replace(
                    "Library/Application Support/",
                    if cfg!(windows) {
                        "AppData/Roaming/"
                    } else {
                        ".config/"
                    },
                );
            }
            self.inspect(&home.join(directory), AGENT, agent)
        }
        if self.scope == "agents" {
            return;
        }
        let npx = if cfg!(windows) {
            "AppData/Local/npm-cache/_npx"
        } else {
            ".npm/_npx"
        };
        for root in self.children(&home.join(npx)) {
            let modules = root.join("node_modules");
            self.npm(&modules, CACHE, 0);
            if !modules.exists() {
                self.inspect(&root.join("package-lock.json"), CACHE, "")
            }
        }
        for cache in [
            ".cache/uv",
            if cfg!(windows) {
                "AppData/Local/uv/cache"
            } else {
                "Library/Caches/uv"
            },
        ] {
            for namespace in self.children(&home.join(cache)) {
                let n = filename(&namespace);
                if !(n.starts_with("archive-v") || n.starts_with("environments-v")) {
                    continue;
                }
                for dir in self.children(&namespace) {
                    if dir.join("lib").is_dir() {
                        self.python(&dir, CACHE)
                    }
                    if filename(&dir).ends_with(".dist-info") {
                        self.inspect(&dir.join("METADATA"), CACHE, "")
                    } else {
                        for child in self.children(&dir) {
                            if filename(&child).ends_with(".dist-info") {
                                self.inspect(&child.join("METADATA"), CACHE, "")
                            }
                        }
                    }
                }
            }
        }
        let mut bases = vec![home.join(".local"), home.join(".npm-global")];
        for root in [".nvm/versions/node", ".pyenv/versions", "Library/Python"] {
            bases.extend(self.children(&home.join(root)))
        }
        if cfg!(windows) {
            self.npm(&home.join("AppData/Roaming/npm/node_modules"), INSTALLED, 0);
            bases.extend(self.children(&home.join("AppData/Local/Programs/Python")));
            bases.extend(self.children(&home.join("AppData/Roaming/Python")));
            self.inspect(
                &home.join("AppData/Roaming/Composer/vendor/composer/installed.json"),
                INSTALLED,
                "",
            );
        } else {
            for dir in [".config/composer", ".composer"] {
                self.inspect(
                    &home.join(dir).join("vendor/composer/installed.json"),
                    INSTALLED,
                    "",
                );
            }
        }
        if self.system && cfg!(target_os = "linux") {
            bases.extend([PathBuf::from("/usr/local"), PathBuf::from("/usr")]);
        }
        if self.system && cfg!(target_os = "macos") {
            bases.extend([PathBuf::from("/usr/local"), PathBuf::from("/opt/homebrew")]);
            bases.extend(self.children(Path::new("/Library/Frameworks/Python.framework/Versions")));
        }
        for base in bases {
            self.npm(&base.join("lib/node_modules"), INSTALLED, 0);
            self.python(&base, INSTALLED);
        }
        for envs in [
            ".local/share/uv/tools",
            ".local/share/pipx/venvs",
            ".virtualenvs",
            ".local/pipx/venvs",
        ] {
            for root in self.children(&home.join(envs)) {
                self.python(&root, INSTALLED)
            }
        }
    }
    fn project(&mut self, root: &Path) {
        if !root.is_dir() || crate::platform::redirected(root).unwrap_or(true) {
            self.issue(root, "This folder is unavailable. Choose it again.");
            return;
        }
        let mut pending = vec![(root.to_owned(), 0)];
        while let Some((path, depth)) = pending.pop() {
            self.count += 1;
            if self.count > 12000 || self.seen.len() > 60000 {
                self.issue(&path, "Folder limit reached. Pick a smaller project.");
                break;
            }
            let Ok(entries) = fs::read_dir(&path) else {
                self.issue(root, "Some folders are inaccessible.");
                continue;
            };
            let mut files = HashSet::new();
            let mut dirs = Vec::new();
            for entry in entries {
                let Ok(entry) = entry else {
                    self.issue(root, "Some folders are inaccessible.");
                    continue;
                };
                let name = entry.file_name().to_string_lossy().into_owned();
                if excluded(&name) {
                    continue;
                }
                let Ok(ty) = entry.file_type() else {
                    self.issue(root, "Some folders are inaccessible.");
                    continue;
                };
                if ty.is_dir() {
                    #[cfg(windows)]
                    if crate::platform::redirected(&entry.path()).unwrap_or(true) {
                        self.issue(&entry.path(), "Skipped a linked directory.");
                        continue;
                    }
                    if name.to_ascii_lowercase().contains("venv")
                        && entry.path().join("pyvenv.cfg").is_file()
                    {
                        self.python(&entry.path(), INSTALLED)
                    }
                    if !skip(&name) {
                        dirs.push(entry.path())
                    }
                } else {
                    files.insert(name);
                }
            }
            if depth >= self.depth && !dirs.is_empty() {
                self.issue(
                    &path,
                    &format!("Subfolders deeper than {} levels were skipped.", self.depth),
                );
                dirs.clear();
            }
            if path == root
                || [".mcp.json", "pyproject.toml", "package.json"]
                    .iter()
                    .any(|k| files.contains(*k))
            {
                for (agent, file) in PROJECT_CONFIGS {
                    self.inspect(&path.join(file), AGENT, agent)
                }
            }
            if path == root && filename(&path) == "node_modules" {
                self.npm(&path, INSTALLED, 0);
                continue;
            }
            if files.contains("pyvenv.cfg") {
                self.python(&path, INSTALLED);
                continue;
            }
            if files.contains("composer.lock") {
                self.inspect(&path.join("composer.lock"), PROJECT, "")
            } else if files.contains("composer.json") {
                self.inspect(&path.join("composer.json"), PROJECT, "")
            }
            // Inspect just the fixed metadata path, never traverse vendor scripts.
            self.inspect(&path.join("vendor/composer/installed.json"), INSTALLED, "");
            let modules = path.join("node_modules");
            if modules.is_dir() {
                self.npm(&modules, INSTALLED, 0)
            }
            for name in [
                "package-lock.json",
                "npm-shrinkwrap.json",
                "uv.lock",
                "poetry.lock",
                "Pipfile.lock",
            ] {
                if files.contains(name) {
                    self.inspect(&path.join(name), PROJECT, "")
                }
            }
            if files.contains("package.json")
                && !files.contains("package-lock.json")
                && !files.contains("npm-shrinkwrap.json")
            {
                self.inspect(&path.join("package.json"), PROJECT, "")
            }
            if files.contains("pyproject.toml")
                && !files.contains("uv.lock")
                && !files.contains("poetry.lock")
            {
                self.inspect(&path.join("pyproject.toml"), PROJECT, "")
            }
            for n in files {
                if n.starts_with("requirements") && (n.ends_with(".txt") || n.ends_with(".in")) {
                    self.inspect(&path.join(&n), PROJECT, "")
                }
                if matches!(
                    n.as_str(),
                    "pnpm-lock.yaml" | "yarn.lock" | "bun.lock" | "bun.lockb"
                ) {
                    self.issue(&path.join(n), "This lockfile format is not covered.")
                }
            }
            pending.extend(dirs.into_iter().rev().map(|d| (d, depth + 1)));
        }
    }
    pub fn collect(&mut self, folders: &[PathBuf]) {
        let live = self.scope == "mac" && self.system;
        let capture = live.then(|| std::thread::spawn(Snapshot::capture));
        if self.scope != "folders" {
            self.defaults()
        }
        if self.scope != "agents" {
            self.folders = folders.len();
            for folder in folders {
                self.project(folder)
            }
        }
        #[cfg(not(target_os = "macos"))]
        if self.scope == "device" && self.system {
            self.mac.snapshot = crate::device::capture(self);
            if !self.mac.snapshot.files_ok {
                self.issue(
                    Path::new("runtime"),
                    "Only partial native module evidence available.",
                )
            }
        }
        if self.scope == "mac" {
            self.collect_mac();
            if let Some(worker) = capture {
                self.observe(worker.join().unwrap_or_default())
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn symlink_and_unsupported() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::write(root.join("real"), "requests==2.1.0").unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("requirements.txt")).unwrap();
        fs::write(root.join("yarn.lock"), "").unwrap();
        let mut inv = Inventory::new(root.clone(), "folders", false, 8);
        inv.collect(&[root]);
        assert!(inv.sites.is_empty());
        assert_eq!(inv.issues.len(), 2)
    }
}
