//! Parse allowlisted package metadata only. No shell evaluation, package imports or installations.
use crate::{
    mac::Mac,
    versions::{Version, normalize},
};
use anyhow::{Result, anyhow, ensure};
use regex::Regex;
use serde_json::{Value as Json, json};
use std::{
    collections::{HashMap, HashSet},
    fs::OpenOptions,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::LazyLock,
};

pub type Str = &'static str;
pub const NPM: Str = "npm";
pub const PYPI: Str = "PyPI";
pub const PHP: Str = "Packagist";
static PHP_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i-u)^[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*$").unwrap());
pub const BREW: Str = "Homebrew";
pub const INSTALLED: Str = "installed";
pub const CACHE: Str = "cache";
pub const PROJECT: Str = "project";
pub const AGENT: Str = "agent";
static NPM_ARG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^((?:@[a-zA-Z0-9._~-]+/)?[a-zA-Z0-9_~][a-zA-Z0-9_.~+-]*)(?:@([^/\s]+))?$").unwrap()
});
static PIP_ARG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([a-zA-Z0-9][a-zA-Z0-9._-]*)(?:\[[a-zA-Z0-9_,.-]+\])?(?:\s*(==|>=|<=|>|<|~=|!=)\s*([^;\s]+))?$").unwrap()
});
static PY_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$").unwrap());
pub static BREW_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9@+._-]{0,150}$").unwrap());

#[derive(Hash, Eq, PartialEq, Clone, Debug)]
pub struct Site {
    pub eco: Str,
    pub name: String,
    pub kind: Str,
    pub path: PathBuf,
    pub version: Option<String>,
    pub parsed: Option<Version>,
    pub agent: Str,
    pub server: String,
}
pub struct Inventory {
    pub home: PathBuf,
    pub scope: String,
    pub system: bool,
    pub depth: usize,
    pub folders: usize,
    pub sites: HashSet<Site>,
    pub seen: HashSet<PathBuf>,
    pub issues: Vec<Json>,
    pub read: HashMap<Str, usize>,
    pub agents: Vec<Json>,
    pub count: usize,
    pub mac: Mac,
}

pub fn filename(p: &Path) -> &str {
    p.file_name().and_then(|s| s.to_str()).unwrap_or_default()
}
pub fn display(home: &Path, path: &Path) -> String {
    if let Ok(p) = path.strip_prefix(home) {
        Path::new("~").join(p).to_string_lossy().into_owned()
    } else {
        path.to_string_lossy().into_owned()
    }
}

pub fn read_file(path: &Path, limit: u64) -> io::Result<String> {
    String::from_utf8(read_bytes(path, limit)?).map_err(|_| io::ErrorKind::InvalidData.into())
}

pub fn read_bytes(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    #[cfg(target_os = "macos")]
    let flags = libc::O_NOFOLLOW_ANY;
    #[cfg(all(unix, not(target_os = "macos")))]
    let flags = {
        if path.canonicalize()? != path {
            return Err(io::Error::from_raw_os_error(libc::ELOOP));
        }
        libc::O_NOFOLLOW
    };
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(flags | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        if crate::platform::redirected(path)? {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.read(true).open(path)?;
    let info = file.metadata()?;
    if !info.is_file() || info.len() > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = Vec::with_capacity(info.len() as usize + 1);
    file.take(info.len() + 1).read_to_end(&mut data)?;
    if data.len() as u64 != info.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(data)
}

/// Only comments and trailing commas outside quoted strings are ignored.
fn jsonc(text: &str) -> Result<Json> {
    if let Ok(v) = serde_json::from_str(text) {
        return Ok(v);
    }
    static COMMENTS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#""(?:\\.|[^"\\])*"|//[^\r\n]*|(?s:/\*.*?\*/)"#).unwrap());
    static TRAIL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#""(?:\\.|[^"\\])*"|,(\s*[\]}])"#).unwrap());
    let clean = COMMENTS.replace_all(text, |c: &regex::Captures| {
        if c[0].starts_with('"') {
            c[0].to_owned()
        } else {
            String::new()
        }
    });
    let clean = TRAIL.replace_all(&clean, |c: &regex::Captures| {
        c.get(1).unwrap_or(c.get(0).unwrap()).as_str().to_owned()
    });
    Ok(serde_json::from_str(&clean)?)
}
fn toml_json(text: &str) -> Result<Json> {
    Ok(serde_json::to_value(toml::from_str::<toml::Value>(text)?)?)
}

fn python_arg(arg: &str) -> Option<(&str, Option<&str>)> {
    let m = PIP_ARG.captures(arg)?;
    Some((
        m.get(1)?.as_str(),
        if m.get(2).map(|v| v.as_str()) == Some("==") {
            m.get(3).map(|v| v.as_str())
        } else {
            None
        },
    ))
}
fn package_arg<'a>(cmd: &str, args: &[&'a str]) -> Option<(Str, &'a str, Option<&'a str>)> {
    let runner = filename(Path::new(cmd));
    let runner = runner
        .strip_suffix(".exe")
        .or_else(|| runner.strip_suffix(".cmd"))
        .unwrap_or(runner);
    let (runner, args) = match (runner, args) {
        ("uv", ["tool", "run", rest @ ..]) => ("uvx", rest),
        ("npm", ["exec" | "x", rest @ ..]) => ("npx", rest),
        ("pipx", ["run", rest @ ..]) => ("pipx", rest),
        (runner @ ("npx" | "uvx" | "pipx"), a) => (runner, a),
        _ => return None,
    };
    let mut it = args.iter().copied().skip_while(|a| {
        matches!(
            *a,
            "--yes"
                | "-y"
                | "--no"
                | "--quiet"
                | "-q"
                | "--"
                | "--no-install"
                | "--offline"
                | "--prefer-offline"
        )
    });
    let mut arg = it.next()?;
    if matches!(arg, "--package" | "-p" | "--from" | "--spec") {
        arg = it.next()?
    }
    for prefix in ["--package=", "--from=", "--spec="] {
        if let Some(v) = arg.strip_prefix(prefix) {
            arg = v;
            break;
        }
    }
    if runner == "npx" {
        let m = NPM_ARG.captures(arg)?;
        Some((NPM, m.get(1)?.as_str(), m.get(2).map(|v| v.as_str())))
    } else {
        let (name, ver) = python_arg(arg)?;
        Some((PYPI, name, ver))
    }
}

impl Inventory {
    pub fn new(home: PathBuf, scope: &str, system: bool, depth: usize) -> Self {
        Self {
            home,
            scope: scope.to_owned(),
            system,
            depth,
            folders: 0,
            sites: HashSet::new(),
            seen: HashSet::new(),
            issues: vec![],
            read: HashMap::new(),
            agents: vec![],
            count: 0,
            mac: Mac::default(),
        }
    }
    pub fn issue(&mut self, path: &Path, detail: &str) {
        if self.issues.len() < 100 {
            self.issues
                .push(json!({"path":display(&self.home,path),"detail":detail}))
        }
    }
    pub fn site(eco: Str, name: &str, raw: Option<&str>, kind: Str, path: &Path) -> Option<Site> {
        if name.is_empty()
            || name.len() > 240
            || !match eco {
                NPM => NPM_ARG.is_match(name) && !name.trim_start_matches('@').contains('@'),
                BREW => BREW_NAME.is_match(name),
                PHP => PHP_NAME.is_match(name),
                _ => PY_NAME.is_match(name),
            }
        {
            return None;
        }
        let parsed = raw.and_then(|s| Version::parse(eco, s));
        let version = parsed.as_ref().and(raw).map(str::to_owned);
        Some(Site {
            eco,
            name: normalize(eco, name),
            kind,
            path: path.to_owned(),
            version,
            parsed,
            agent: "",
            server: String::new(),
        })
    }
    fn add(&mut self, eco: Str, name: &str, raw: Option<&str>, kind: Str, path: &Path) {
        if let Some(site) = Self::site(eco, name, raw, kind, path) {
            self.sites.insert(site);
        }
    }
    fn config(&mut self, data: &Json, path: &Path, agent: Str) -> Result<()> {
        ensure!(data.is_object(), "Invalid agent settings");
        let mut sections = vec![
            &data["mcpServers"],
            &data["servers"],
            &data["mcp_servers"],
            &data["mcp"]["servers"],
        ];
        if let Some(projects) = data["projects"].as_object() {
            sections.extend(projects.values().map(|v| &v["mcpServers"]))
        }
        for section in sections {
            let Some(values) = section.as_object() else {
                continue;
            };
            for (key, spec) in values {
                ensure!(spec.is_object(), "Invalid server");
                let key = key.chars().take(90).collect::<String>();
                let disabled = spec["disabled"] == true || spec["enabled"] == false;
                let state = if disabled {
                    "Disabled"
                } else if spec["url"]
                    .as_str()
                    .or_else(|| spec["serverUrl"].as_str())
                    .is_some_and(|s| !s.is_empty())
                {
                    "Remote"
                } else {
                    "Unrecognized command"
                };
                let mut entry = json!({"agent":agent,"server":key,"path":display(&self.home,path),"state":state});
                if !disabled
                    && let (Some(command), Some(args)) =
                        (spec["command"].as_str(), spec["args"].as_array())
                    && let Some(args) = args.iter().map(|a| a.as_str()).collect::<Option<Vec<_>>>()
                    && let Some((eco, name, ver)) = package_arg(command, &args)
                    && let Some(mut site) = Self::site(eco, name, ver, AGENT, path)
                {
                    site.agent = agent;
                    site.server = key;
                    entry["state"] = json!(if site.version.is_some() {
                        "Pinned"
                    } else {
                        "Version unknown"
                    });
                    entry["name"] = json!(site.name);
                    entry["version"] = json!(site.version);
                    entry["ecosystem"] = json!(eco);
                    self.sites.insert(site);
                }
                self.agents.push(entry);
            }
        }
        Ok(())
    }
    pub fn inspect(&mut self, path: &Path, kind: Str, agent: Str) {
        if self.seen.contains(path) {
            return;
        }
        if self.seen.len() >= 60000 {
            self.issue(path, "File limit reached. Try a smaller folder.");
            return;
        }
        let limit = if agent.is_empty() {
            24_000_000
        } else {
            4_000_000
        };
        let raw = match read_file(path, limit) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return,
            #[cfg(target_os = "macos")]
            Err(err) if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::EMLINK)) => {
                // Homebrew sometimes links Python metadata from lib into a versioned keg.
                if self.system
                    && kind == INSTALLED
                    && matches!(filename(path), "METADATA" | "PKG-INFO")
                    && let Ok(dest) = path.canonicalize()
                    && filename(path) == filename(&dest)
                    && dest != path
                    && ["/opt/homebrew", "/usr/local"].iter().any(|base| {
                        path.starts_with(Path::new(base).join("lib"))
                            && dest.starts_with(Path::new(base).join("Cellar"))
                    })
                {
                    self.inspect(&dest, kind, agent);
                    return;
                }
                if std::fs::symlink_metadata(path).is_ok() {
                    self.issue(path, "Skipped a symbolic link.")
                }
                return;
            }
            other => other,
        };
        let parsed = raw.map_err(anyhow::Error::from).and_then(|raw| {
            self.seen.insert(path.to_owned());
            self.parse(path, kind, agent, raw.trim_start_matches('\u{feff}'))
        });
        if parsed.is_ok() {
            *self.read.entry(kind).or_default() += 1
        } else {
            self.issue(path, "Could not read or understand this file.")
        }
    }
    fn parse(&mut self, path: &Path, kind: Str, agent: Str, text: &str) -> Result<()> {
        let file = filename(path);
        if !agent.is_empty() {
            let data = if file.ends_with(".toml") {
                toml_json(text)?
            } else {
                jsonc(text)?
            };
            return self.config(&data, path, agent);
        }
        match file {
            "composer.lock" | "installed.json" => {
                // Never evaluate installed.php or Composer plugins. v1 uses an array,
                // v2 an object. Packages in the lock are project evidence only.
                let data: Json = serde_json::from_str(text)?;
                let mut groups = vec![];
                if file == "installed.json" && data.is_array() {
                    groups.push(&data);
                } else {
                    groups.push(&data["packages"]);
                    if file == "composer.lock" && data.get("packages-dev").is_some() {
                        groups.push(&data["packages-dev"]);
                    }
                }
                let mut parsed = Vec::new();
                for group in groups {
                    for p in group
                        .as_array()
                        .ok_or_else(|| anyhow!("Invalid Composer packages"))?
                    {
                        let name = p["name"]
                            .as_str()
                            .ok_or_else(|| anyhow!("Missing Composer package name"))?;
                        let raw = p["version"]
                            .as_str()
                            .or_else(|| p["version_normalized"].as_str());
                        parsed.push(
                            Self::site(PHP, name, raw, kind, path)
                                .ok_or_else(|| anyhow!("Invalid Composer package name"))?,
                        );
                    }
                }
                self.sites.extend(parsed);
            }
            "composer.json" => {
                let data: Json = serde_json::from_str(text)?;
                ensure!(data.is_object(), "Invalid composer.json");
                for group in ["require", "require-dev"] {
                    if let Some(entries) = data.get(group) {
                        for (name, spec) in entries
                            .as_object()
                            .ok_or_else(|| anyhow!("Invalid require"))?
                        {
                            // Exclude interpreter and extension constraints such as php and ext-json.
                            if PHP_NAME.is_match(name) {
                                self.add(PHP, name, spec.as_str(), PROJECT, path);
                            }
                        }
                    }
                }
            }
            "METADATA" | "PKG-INFO" => {
                let header = text.split_once("\n\n").map_or(text, |p| p.0);
                let field = |key: &str| {
                    header.lines().find_map(|s| {
                        let (name, v) = s.split_once(':')?;
                        if name.eq_ignore_ascii_case(key) {
                            v.split_whitespace().next()
                        } else {
                            None
                        }
                    })
                };
                let name = field("Name").ok_or_else(|| anyhow!("No package name"))?;
                if let Some(site) = Self::site(PYPI, name, field("Version"), kind, path) {
                    if matches!(self.scope.as_str(), "mac" | "device") && kind == INSTALLED {
                        self.mac.metadata(&site, header)
                    }
                    self.sites.insert(site);
                }
            }
            "package-lock.json" | "npm-shrinkwrap.json" | ".package-lock.json" => {
                let data = jsonc(text)?;
                ensure!(data.is_object(), "Invalid lockfile");
                if let Some(pkgs) = data["packages"].as_object() {
                    for (location, item) in pkgs {
                        if let Some((_, fallback)) = location.rsplit_once("node_modules/")
                            && item["link"] != true
                        {
                            let name = item["name"]
                                .as_str()
                                .filter(|n| !n.is_empty())
                                .unwrap_or(fallback);
                            self.add(NPM, name, item["version"].as_str(), kind, path)
                        }
                    }
                } else {
                    let mut pending = vec![&data];
                    while let Some(item) = pending.pop() {
                        if let Some(deps) = item["dependencies"].as_object() {
                            for (pkg, entry) in deps {
                                self.add(NPM, pkg, entry["version"].as_str(), kind, path);
                                pending.push(entry);
                            }
                        }
                    }
                }
            }
            "package.json" => {
                if kind == PROJECT {
                    let data = jsonc(text)?;
                    ensure!(data.is_object(), "Invalid project");
                    for group in ["dependencies", "devDependencies", "optionalDependencies"] {
                        if let Some(deps) = data[group].as_object() {
                            for (pkg, ver) in deps {
                                self.add(NPM, pkg, ver.as_str(), kind, path)
                            }
                        }
                    }
                } else {
                    // Ignore arbitrary package scripts, README data and other unrelated fields.
                    #[derive(serde::Deserialize)]
                    struct Pkg<'a> {
                        name: Option<&'a str>,
                        version: Option<&'a str>,
                    }
                    if let Ok(pkg) = serde_json::from_str::<Pkg>(text) {
                        if let Some(name) = pkg.name {
                            self.add(NPM, name, pkg.version, kind, path)
                        }
                    } else {
                        let data = jsonc(text)?;
                        ensure!(data.is_object(), "Invalid package");
                        if let Some(name) = data["name"].as_str() {
                            self.add(NPM, name, data["version"].as_str(), kind, path)
                        }
                    }
                }
            }
            "uv.lock" | "poetry.lock" => {
                let data = toml_json(text)?;
                for pkg in data["package"]
                    .as_array()
                    .ok_or_else(|| anyhow!("No packages"))?
                {
                    self.add(
                        PYPI,
                        pkg["name"]
                            .as_str()
                            .ok_or_else(|| anyhow!("Missing name"))?,
                        pkg["version"].as_str(),
                        kind,
                        path,
                    );
                }
            }
            "Pipfile.lock" => {
                let data: Json = serde_json::from_str(text)?;
                for group in ["default", "develop"] {
                    if let Some(pkgs) = data[group].as_object() {
                        for (name, item) in pkgs {
                            self.add(
                                PYPI,
                                name,
                                item["version"]
                                    .as_str()
                                    .map(|s| s.strip_prefix("==").unwrap_or(s)),
                                kind,
                                path,
                            )
                        }
                    }
                }
            }
            "pyproject.toml" => {
                let data = toml_json(text)?;
                let project = &data["project"];
                let mut groups = vec![&project["dependencies"]];
                if let Some(deps) = project["optional-dependencies"].as_object() {
                    groups.extend(deps.values())
                }
                for group in groups {
                    if let Some(deps) = group.as_array() {
                        for dep in deps.iter().filter_map(Json::as_str) {
                            self.requirement(dep, path)
                        }
                    }
                }
            }
            _ if file.starts_with("requirements") => {
                for line in text.lines() {
                    self.requirement(line, path)
                }
            }
            _ => {}
        }
        Ok(())
    }
    fn requirement(&mut self, line: &str, path: &Path) {
        let trimmed = line.split(['#', ';']).next().unwrap_or("").trim();
        if trimmed.starts_with(['-', '\\']) || trimmed.is_empty() {
            return;
        }
        let (pkg, version) = python_arg(trimmed).unwrap_or_else(|| {
            (
                trimmed
                    .split(|c: char| !c.is_ascii_alphanumeric() && !"._-".contains(c))
                    .next()
                    .unwrap_or(""),
                None,
            )
        });
        self.add(PYPI, pkg, version, PROJECT, path);
    }
    pub fn stats(&self) -> Json {
        let unique = self
            .sites
            .iter()
            .map(|s| (s.eco, &s.name, &s.version))
            .collect::<HashSet<_>>()
            .len();
        let sources=[(AGENT,"AI tool settings"),(CACHE,"Tool caches"),(INSTALLED,"Installed packages"),(PROJECT,"Project dependencies")]
            .map(|(id,label)|json!({"id":id,"label":label,"count":self.sites.iter().filter(|s|s.kind==id).count(),"files":self.read.get(id).copied().unwrap_or(0)}));
        let mut result = json!({"scope":self.scope,"folders":self.folders,"total":self.sites.len(),"unique":unique,
            "files":self.seen.len(),"agents":self.agents,"issues":self.issues,
            "unresolved":self.sites.iter().filter(|s|s.version.is_none()).count(),"sources":sources});
        if self.scope == "mac" {
            result["mac"] = self.mac.stats()
        } else if self.scope == "device" {
            result["device"] =
                json!({"mappings":self.mac.snapshot.files_ok,"network_checked":false});
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn commands() {
        assert_eq!(
            package_arg("npx", &["-y", "@org/pkg@1.2.3"]),
            Some((NPM, "@org/pkg", Some("1.2.3")))
        );
        assert_eq!(
            package_arg("uv", &["tool", "run", "--from", "foo[extra]==1.0"]),
            Some((PYPI, "foo", Some("1.0")))
        );
        assert_eq!(package_arg("sh", &["-c", "npx foo"]), None);
        assert_eq!(package_arg("npx", &["file:/example"]), None);
        assert_eq!(
            package_arg("npm", &["exec", "--yes", "a"]),
            Some((NPM, "a", None))
        );
    }
    #[test]
    fn json_comments() {
        let parsed =
            jsonc("{\"x\":\"https://example.invalid/\", /*x*/ \"list\":[1,], //note\n}").unwrap();
        assert_eq!(parsed["list"], json!([1]));
    }
}
