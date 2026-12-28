use crate::{
    discovery::{excluded, skip},
    inventory::{
        BREW, BREW_NAME, INSTALLED, Inventory, PYPI, Site, Str, display, filename, read_file,
    },
    processes::{Process, Snapshot, network_rank},
    versions::normalize,
};
use serde::Serialize;
use serde_json::{Value as Json, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    fs,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

const PROJECTS: [&str; 10] = [
    "Documents/repos",
    "Documents/ChatGPT",
    "Code",
    "Projects",
    "Developer",
    "LRuns",
    ".venvs",
    "Library/Caches/pypoetry/virtualenvs",
    "miniconda3/envs",
    "anaconda3/envs",
];
fn app_dir(name: &str) -> bool {
    matches!(
        name,
        "lib"
            | "libexec"
            | "frameworks"
            | "versions"
            | "resources"
            | "contents"
            | "venv"
            | ".venv"
            | "site-packages"
            | "python.framework"
            | "runtime"
            | "python"
            | "bin"
            | "env"
            | "macos"
    ) || ["python", "cpython", "framework-", "3."]
        .iter()
        .any(|prefix| name.starts_with(prefix))
        || name.contains("venv")
}
#[derive(Default)]
pub struct Mac {
    pub snapshot: Snapshot,
    packages: HashSet<PathBuf>,
    reverse: HashMap<(PathBuf, String), BTreeSet<String>>,
    requested: HashSet<(PathBuf, String)>,
    pub kegs: HashMap<PathBuf, Site>,
    direct: HashMap<(PathBuf, String, String), BTreeSet<String>>,
    pub libraries: HashMap<PathBuf, HashSet<PathBuf>>,
    mapped: HashMap<PathBuf, Vec<(u32, PathBuf)>>,
    owners: HashMap<PathBuf, String>,
    visited: HashSet<PathBuf>,
    unsupported: usize,
}
#[derive(Default, Serialize, Debug)]
pub struct Exposure {
    pub state: Str,
    pub network: Str,
    pub processes: Vec<Process>,
    pub mapped_files: BTreeSet<String>,
    pub formula: String,
    pub linked: bool,
    pub application: String,
    pub dependency_chains: Vec<Vec<String>>,
    pub direct_consumers: BTreeSet<String>,
}
impl Mac {
    pub fn metadata(&mut self, site: &Site, header: &str) {
        let dir = site.path.parent().unwrap();
        let root = dir.parent().unwrap();
        self.packages.insert(root.to_owned());
        if dir.join("REQUESTED").is_file() {
            self.requested.insert((root.to_owned(), site.name.clone()));
        }
        for line in header.lines() {
            let Some((key, val)) = line.split_once(':') else {
                continue;
            };
            if !key.eq_ignore_ascii_case("Requires-Dist") || val.contains(';') {
                continue;
            }
            let name = val
                .trim_start()
                .split(|c: char| !c.is_ascii_alphanumeric() && !"._-".contains(c))
                .next()
                .unwrap_or("");
            if !(1..=240).contains(&name.len()) || !name.as_bytes()[0].is_ascii_alphanumeric() {
                continue;
            }
            self.reverse
                .entry((root.to_owned(), normalize(PYPI, name)))
                .or_default()
                .insert(site.name.clone());
        }
    }
    fn chains(&self, root: &Path, package: &str) -> Vec<Vec<String>> {
        let mut found = vec![];
        let mut pending = VecDeque::from([vec![package.to_owned()]]);
        let mut seen = HashSet::new();
        while seen.len() < 250 && found.len() < 6 {
            let Some(path) = pending.pop_front() else {
                break;
            };
            let child = &path[0];
            if !seen.insert(child.clone()) {
                continue;
            }
            let key = (root.to_owned(), child.clone());
            let parents: Vec<_> = self
                .reverse
                .get(&key)
                .into_iter()
                .flatten()
                .filter(|p| !path.contains(*p))
                .collect();
            if path.len() > 1
                && (self.requested.contains(&key) || parents.is_empty() || path.len() >= 6)
            {
                found.push(path.clone())
            }
            if path.len() < 6 {
                for pkg in parents {
                    let mut next = path.clone();
                    next.insert(0, pkg.clone());
                    pending.push_back(next);
                }
            }
        }
        found
    }
    pub fn stats(&self) -> Json {
        json!({"formulas":self.kegs.len(),"native_libraries":self.libraries.values().map(HashSet::len).sum::<usize>(),
            "python_environments":self.packages.len(),"other_taps_skipped":self.unsupported,
            "mappings":self.snapshot.files_ok,"listeners":self.snapshot.tcp_ok,"helper_labels":self.snapshot.labels_ok})
    }
    fn python_proof(&self, site: &Site, root: &Path) -> BTreeMap<u32, Str> {
        let mut pids: BTreeMap<u32, Str> = self
            .snapshot
            .environments
            .get(root)
            .into_iter()
            .flatten()
            .map(|&pid| (pid, "environment"))
            .collect();
        if pids.is_empty() {
            return pids;
        }
        if let Ok(records) = read_file(&site.path.with_file_name("RECORD"), 4_000_000) {
            let mut csv = csv::ReaderBuilder::new()
                .has_headers(false)
                .flexible(true)
                .from_reader(records.as_bytes());
            for r in csv.records().flatten() {
                let Some(first) = r.get(0) else { continue };
                if ![".so", ".dylib", ".pyd", ".dll"]
                    .iter()
                    .any(|s| first.ends_with(s))
                {
                    continue;
                }
                let rel = Path::new(first);
                if rel.components().any(|c| {
                    matches!(
                        c,
                        Component::RootDir | Component::ParentDir | Component::Prefix(_)
                    )
                }) {
                    continue;
                }
                let path = root.join(rel);
                if self.snapshot.mapped.contains_key(&path)
                    && path.canonicalize().is_ok_and(|p| p == path)
                {
                    for pid in self.snapshot.exact(&path) {
                        pids.insert(pid, "extension");
                    }
                }
            }
        }
        pids
    }
    pub fn evidence(&self, home: &Path, s: &Site, resource: bool, decoder: bool) -> Arc<Exposure> {
        let mut out = Exposure::default();
        let mut pids = BTreeMap::new();
        if s.eco == BREW {
            let keg = s.path.parent().unwrap();
            let cellar = keg.parent().unwrap().parent().unwrap();
            out.formula = s.name.clone();
            if let Some(deps) =
                self.direct
                    .get(&(cellar.to_owned(), s.name.clone(), filename(keg).into()))
            {
                out.direct_consumers = deps.clone()
            }
            for (pid, file) in self.mapped.get(keg).into_iter().flatten() {
                if decoder && !filename(file).starts_with("libbrotlidec.") {
                    continue;
                }
                if resource {
                    pids.insert(*pid, "owner");
                } else if file.extension().is_some_and(|x| x == "dylib") {
                    pids.insert(*pid, "library");
                    out.mapped_files.insert(display(home, file));
                } else if file.starts_with(keg.join("bin")) && !pids.contains_key(pid) {
                    pids.insert(*pid, "executable");
                    out.mapped_files.insert(display(home, file));
                }
            }
            if let Some(prefix) = cellar.parent() {
                let link = prefix.join("bin").join(&s.name);
                out.linked =
                    link.is_symlink() && link.canonicalize().is_ok_and(|p| p.starts_with(keg));
            }
        } else if s.eco == crate::inventory::NPM
            && s.kind == INSTALLED
            && let Some(root) = s.path.parent()
        {
            for path in self.snapshot.mapped.keys() {
                if let Ok(relative) = path.strip_prefix(root)
                    && !relative
                        .components()
                        .any(|p| p.as_os_str() == "node_modules")
                    && path.extension().is_some_and(|s| {
                        matches!(s.to_str(), Some("node" | "dll" | "so" | "dylib"))
                    })
                {
                    for pid in self.snapshot.exact(path) {
                        pids.insert(pid, "native module");
                    }
                }
            }
        } else if s.eco == PYPI && s.kind == INSTALLED {
            let root = s.path.parent().unwrap().parent().unwrap();
            out.dependency_chains = self.chains(root, &s.name);
            out.application = self.owners.get(root).cloned().unwrap_or_default();
            for parent in root.ancestors().skip(1) {
                if let Some(keg) = self.kegs.get(parent) {
                    out.formula = keg.name.clone();
                    break;
                }
                if out.application.is_empty() {
                    let n = filename(parent);
                    if n.contains("venv") {
                        out.application = parent.parent().map_or("", filename).into()
                    } else if n.ends_with(".app") {
                        out.application = n.into()
                    }
                }
            }
            pids = self.python_proof(s, root);
        }
        out.processes = pids
            .into_iter()
            .map(|(pid, proof)| self.snapshot.describe(pid, proof))
            .collect();
        let direct = out.processes.iter().any(Process::direct);
        out.state = if direct {
            "loaded"
        } else if !out.processes.is_empty() {
            "environment"
        } else {
            s.kind
        };
        out.network = out
            .processes
            .iter()
            .filter(|p| !direct || p.direct())
            .map(|p| p.network)
            .min_by_key(|s| network_rank(s))
            .unwrap_or("unobserved");
        Arc::new(out)
    }
}
impl Inventory {
    pub fn cellar(&mut self, cellar: &Path) {
        if !cellar.canonicalize().is_ok_and(|p| p == cellar) {
            return;
        }
        for formula in self.children(cellar) {
            if !BREW_NAME.is_match(filename(&formula)) {
                continue;
            }
            for keg in self.children(&formula) {
                let path = keg.join("INSTALL_RECEIPT.json");
                if !path.is_file() {
                    continue;
                }
                let warning = "Could not read this Homebrew receipt or library directory.";
                let Ok(data) = read_file(&path, 4_000_000)
                    .and_then(|s| serde_json::from_str::<Json>(&s).map_err(std::io::Error::other))
                else {
                    self.issue(&path, warning);
                    continue;
                };
                if !data["source"].is_object() {
                    self.issue(&path, warning);
                    continue;
                }
                if data["source"]["tap"] != "homebrew/core" {
                    self.mac.unsupported += 1;
                    continue;
                }
                let Some(site) = Self::site(
                    BREW,
                    filename(&formula),
                    Some(filename(&keg)),
                    INSTALLED,
                    &path,
                ) else {
                    continue;
                };
                self.mac.kegs.insert(keg.clone(), site.clone());
                self.seen.insert(path.clone());
                *self.read.entry(INSTALLED).or_default() += 1;
                if let Some(deps) = data["runtime_dependencies"].as_array() {
                    for dep in deps {
                        if dep["declared_directly"] == true
                            && let (Some(name), Some(ver)) =
                                (dep["full_name"].as_str(), dep["pkg_version"].as_str())
                            && BREW_NAME.is_match(name)
                        {
                            self.mac
                                .direct
                                .entry((cellar.to_owned(), name.into(), ver.into()))
                                .or_default()
                                .insert(site.name.clone());
                        }
                    }
                }
                self.sites.insert(site);
                for base in [keg.join("lib"), keg.join("libexec/lib")] {
                    if !base.is_dir() || !base.canonicalize().is_ok_and(|p| p == base) {
                        continue;
                    }
                    let Ok(entries) = fs::read_dir(&base) else {
                        self.issue(&path, warning);
                        continue;
                    };
                    for item in entries.flatten() {
                        let n = item.file_name();
                        let name = n.to_string_lossy();
                        if name.ends_with(".dylib") && item.file_type().is_ok_and(|t| t.is_file()) {
                            self.mac
                                .libraries
                                .entry(keg.clone())
                                .or_default()
                                .insert(item.path());
                        } else if name.starts_with("python")
                            && item.file_type().is_ok_and(|t| t.is_dir())
                        {
                            self.site_packages(&item.path().join("site-packages"), INSTALLED);
                        }
                    }
                }
            }
        }
    }
    fn environments(&mut self, root: &Path, app: Option<&str>, depth: usize) {
        if depth > if app.is_some() { 10 } else { 5 } || self.mac.visited.contains(root) {
            return;
        }
        if self.mac.visited.len() >= 24000 {
            if self.mac.visited.len() == 24000 {
                self.issue(
                    root,
                    "App and environment search stopped at 24,000 directories.",
                );
                self.mac.visited.insert(root.to_owned());
            }
            return;
        }
        self.mac.visited.insert(root.to_owned());
        if filename(root) == "site-packages" {
            self.site_packages(root, INSTALLED);
            if let Some(app) = app {
                self.mac.owners.insert(root.to_owned(), app.into());
            }
            return;
        }
        let Ok(entries) = fs::read_dir(root) else {
            self.issue(root, "Could not inspect this environment directory.");
            return;
        };
        let mut children = vec![];
        for item in entries.flatten() {
            let os_name = item.file_name();
            let name = os_name.to_string_lossy();
            if excluded(&name) {
                continue;
            }
            let Ok(ty) = item.file_type() else { continue };
            if (name == "pyvenv.cfg" && ty.is_file()) || (name == "conda-meta" && ty.is_dir()) {
                self.python(root, INSTALLED);
                let owner = app.unwrap_or_else(|| {
                    if filename(root).to_ascii_lowercase().contains("venv") {
                        root.parent().map_or("", filename)
                    } else {
                        filename(root)
                    }
                });
                for lib in self.children(&root.join("lib")) {
                    if filename(&lib).starts_with("python") {
                        self.mac
                            .owners
                            .insert(lib.join("site-packages"), owner.into());
                    }
                }
                return;
            }
            if !ty.is_dir() {
                continue;
            }
            let lower = name.to_ascii_lowercase();
            if app.is_some() {
                if !app_dir(&lower) {
                    continue;
                }
            } else if !lower.contains("venv")
                && (skip(&name)
                    || lower.ends_with(".app")
                    || matches!(lower.as_str(), "out" | "coverage" | "data" | "logs"))
            {
                continue;
            }
            children.push(item.path());
        }
        for sub in children {
            self.environments(&sub, app, depth + 1)
        }
    }
    pub fn collect_mac(&mut self) {
        if self.system {
            for prefix in ["/opt/homebrew/Cellar", "/usr/local/Cellar"] {
                self.cellar(Path::new(prefix))
            }
        }
        for path in PROJECTS {
            let dir = self.home.join(path);
            if dir.is_dir() && dir.canonicalize().is_ok_and(|p| p == dir) {
                self.environments(&dir, None, 0)
            }
        }
        let mut roots = vec![self.home.join("Applications")];
        if self.system {
            roots.push("/Applications".into())
        }
        for dir in roots {
            if !dir.is_dir() || !dir.canonicalize().is_ok_and(|p| p == dir) {
                continue;
            }
            for app in self.children(&dir) {
                if filename(&app).ends_with(".app") {
                    self.environments(&app, Some(filename(&app)), 0)
                }
            }
        }
    }
    pub fn observe(&mut self, mut snapshot: Snapshot) {
        if !snapshot.files_ok {
            self.issue(
                Path::new("runtime"),
                "Loaded files unavailable. Runtime exposure is unknown.",
            )
        } else if !snapshot.tcp_ok {
            self.issue(
                Path::new("listeners"),
                "TCP listener data unavailable. Network exposure is unknown.",
            )
        }
        if !snapshot.labels_ok {
            self.issue(Path::new("helpers"), "Some helper labels are unavailable.")
        }
        self.mac.mapped.clear();
        for path in snapshot.mapped.keys() {
            let Some(keg) = path.ancestors().find(|p| self.mac.kegs.contains_key(*p)) else {
                continue;
            };
            if path.extension().is_some_and(|v| v == "dylib") {
                self.mac
                    .libraries
                    .entry(keg.to_owned())
                    .or_default()
                    .insert(path.clone());
            }
            for pid in snapshot.exact(path) {
                self.mac
                    .mapped
                    .entry(keg.to_owned())
                    .or_default()
                    .push((pid, path.clone()));
                if path.parent() == Some(keg.join("bin").as_path())
                    && snapshot
                        .executables
                        .get(&pid)
                        .is_some_and(|n| n == filename(path))
                    && let Some(ver) = self.mac.kegs[keg].version.as_ref()
                {
                    snapshot.versions.insert(pid, ver.clone());
                }
            }
        }
        self.mac.snapshot = snapshot;
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    #[test]
    fn replaced_file_is_not_a_direct_match() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().canonicalize().unwrap();
        let file = tmp.join("Cellar/brotli/1.2.0/lib/libbrotlidec.1.dylib");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, b"old").unwrap();
        let inode = file.metadata().unwrap().ino();
        let mut snapshot = Snapshot::default();
        snapshot.fields(
            format!("p777777\0cnode\0\nftxt\0i{inode}\0n{}\0\n", file.display()).as_bytes(),
            false,
        );
        assert_eq!(snapshot.exact(&file), vec![777777]);
        fs::rename(&file, file.with_extension("old")).unwrap();
        fs::write(&file, b"new").unwrap();
        assert!(snapshot.exact(&file).is_empty());
    }
}
