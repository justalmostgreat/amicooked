use crate::{
    catalog::{Catalog, Meta, Record, select},
    component::{self, Component},
    inventory::{AGENT, BREW, CACHE, INSTALLED, Inventory, PROJECT, PYPI, Site, Str, display},
    mac::Exposure,
    versions::{Matcher, Status, Version},
};
use anyhow::Result;
use chrono::Utc;
use serde::Serialize;
use serde_json::{Value as Json, json};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::Arc,
};

pub const DEMO: Str = "CVE-2026-111497";
pub const LEVELS: [Str; 5] = ["critical", "high", "medium", "low", "unknown"];
const TIERS: [Str; 8] = [
    "Fix first",
    "Prioritize",
    "Review soon",
    "Review",
    "Check project",
    "Cache only",
    "Verify",
    "Outside range",
];

#[derive(Clone, Serialize, Debug)]
pub struct Package {
    pub id: String,
    pub label: String,
    pub name: String,
    pub ecosystem: String,
    pub level: String,
    pub published: String,
    pub summary: String,
    pub affected: String,
    pub exploited: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition: Option<Str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
}
impl Package {
    fn new(row: &Record, db: &Catalog, mac: bool) -> Self {
        let condition = match row.display.as_str() {
            DEMO => {
                "Decoding untrusted data, including web responses, can trigger this issue even without a listening port."
            }
            "CVE-2026-63374" => {
                "Requires a redirected TLS connection to certain non-ASCII domains."
            }
            "CVE-2026-64847" => {
                "Check whether AnyIO process workers can write enough error output to stall."
            }
            "CVE-2026-48710" => {
                "Check whether a running web app trusts URL paths for access decisions. A local tool using standard input alone does not establish this."
            }
            "CVE-2025-48384" => {
                "Avoid cloning untrusted repositories with recursive submodules until Git is updated."
            }
            "CVE-2026-42271" => {
                "Check whether this environment serves the LiteLLM proxy's MCP test endpoints."
            }
            "CVE-2026-59822" => "Check for a LiteLLM proxy serving MCP with OAuth passthrough.",
            _ => "",
        };
        Self {
            id: row.id.clone(),
            label: row.display.clone(),
            name: row.name.clone(),
            ecosystem: row.eco.clone(),
            level: row.level.clone(),
            published: row.published.clone(),
            summary: row.summary.clone(),
            affected: row.describe(),
            exploited: db.known.get(&row.display).cloned(),
            condition: mac.then_some(condition),
            resource: mac.then(|| row.resource.clone()),
            origin: mac.then(|| {
                if row.origin.is_empty() {
                    "OSV".into()
                } else {
                    row.origin.clone()
                }
            }),
            confidence: mac.then(|| row.confidence.clone()),
        }
    }
}

#[derive(Serialize, Debug)]
pub struct Entry {
    pub kind: Str,
    pub status: Status,
    pub version: Option<String>,
    pub fix: Option<String>,
    pub path: String,
    pub agent: Str,
    pub server: String,
    pub other_advisories: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exposure: Option<Arc<Exposure>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<Str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<Str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub component: Option<Component>,
}
#[derive(Serialize, Debug)]
pub struct Row {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worst_case: Option<Str>,
    #[serde(flatten)]
    pub pkg: Package,
    pub status: Status,
    pub evidence: Vec<Entry>,
}
#[derive(Serialize)]
pub struct Report<'a> {
    pub catalog: &'a Meta,
    pub source: Str,
    pub stats: Json,
    pub query: Option<String>,
    pub status: Str,
    pub rows: Vec<Row>,
    pub counts: Json,
    pub packages: Vec<Package>,
    pub date: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exposure_summary: Option<Json>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix_plan: Option<Vec<Json>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exposure_filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub returned: Option<usize>,
    pub daily_warning: Option<Str>,
}
pub fn severity(label: &str) -> usize {
    LEVELS.iter().position(|a| *a == label).unwrap_or(4)
}
fn source(kind: &str) -> usize {
    match kind {
        AGENT => 0,
        INSTALLED => 1,
        PROJECT => 2,
        _ => 3,
    }
}
fn tier(pkg: &Package, e: &Entry, exp: &Exposure) -> usize {
    match e.status {
        Status::Unknown => return 6,
        Status::Outside => return 7,
        _ => {}
    }
    if e.kind == CACHE {
        return 5;
    }
    if e.kind == PROJECT {
        return 4;
    }
    let loaded = exp.state == "loaded";
    let network = exp.network == "network";
    let severe = severity(&pkg.level) < 2;
    let exploited = pkg.exploited.is_some();
    // A Git process is only evidence of the owner. The affected feature is a SASL server.
    if !exploited && e.component.as_ref().is_some_and(Component::server_only) {
        return 3;
    }
    if loaded && (exploited || network && severe) {
        0
    } else if exploited || loaded && (network || severe) || network && severe {
        1
    } else if severe || loaded || network || e.kind == AGENT {
        2
    } else {
        3
    }
}
fn rank(p: &Package, e: &Entry) -> [usize; 7] {
    let Some(x) = &e.exposure else { return [0; 7] };
    [
        tier(p, e, x),
        p.exploited.is_none() as usize,
        (x.network != "network") as usize,
        (x.state != "loaded") as usize,
        (!x.linked) as usize,
        severity(&p.level),
        (x.state != "environment") as usize,
    ]
}
fn webui(p: &Package, x: &Exposure) -> bool {
    p.name == "open-webui"
        || x.dependency_chains
            .iter()
            .flatten()
            .any(|n| n == "open-webui")
}
fn action(p: &Package, e: &Entry, x: &Exposure) -> Str {
    if e.status == Status::Outside {
        return "";
    }
    if e.status == Status::Unknown && e.component.is_some() {
        return "Verify the bundled component before changing the owning formula.";
    }
    if e.status == Status::Unknown {
        return "Confirm the exact version and applicable advisory before changing anything.";
    }
    match e.kind {
        CACHE => {
            return "Check whether this cache is still used. Refresh the owning tool before reusing it.";
        }
        AGENT => {
            return "Review the agent's package pin and restart the helper after an approved update.";
        }
        PROJECT => {
            return "Check the deployed version, then update the project's dependency and lockfile together.";
        }
        _ => {}
    }
    if e.component.as_ref().is_some_and(Component::server_only) {
        return "Check for a SASL server. Git's email tool uses the client side.";
    }
    if !x.formula.is_empty() {
        if x.formula == "brotli" && p.label == DEMO {
            return if x.processes.iter().any(|p| p.process == "node") {
                "Update Homebrew Brotli and Node.js. Restart affected apps and helpers, then rescan."
            } else {
                "Update Homebrew Brotli. Restart affected apps and helpers, then rescan."
            };
        }
        if p.resource.as_ref().is_some_and(|r| !r.is_empty()) || p.ecosystem == PYPI {
            return if x.formula == "yt-dlp" {
                "Update yt-dlp through Homebrew. Verify its separate bundled copy afterwards."
            } else {
                "Update the owning Homebrew formula through Homebrew. Verify its separate bundled copy afterwards."
            };
        }
        return "Update this formula through Homebrew. Restart any apps using the old copy and rescan.";
    }
    if webui(p, x) {
        return "Back up Open WebUI, update it with compatible dependencies and recheck its environment.";
    }
    if p.name == "anyio" {
        return "Check Python and app version constraints before updating each environment.";
    }
    if p.name == "litellm" {
        return "Upgrade the project's LiteLLM dependency before serving its proxy and recheck the environment.";
    }
    if p.ecosystem == PYPI {
        return "Update the owning app or its dependency pins and recheck this Python environment.";
    }
    "Update the owning tool with a compatible release and rescan."
}

fn sorting(a: &Row, b: &Row) -> Ordering {
    let key = |r: &Row| {
        let e = &r.evidence[0];
        let kind = source(e.kind);
        (
            r.status,
            rank(&r.pkg, e),
            r.pkg.exploited.is_none(),
            kind == 3,
            severity(&r.pkg.level),
            kind,
        )
    };
    key(a)
        .cmp(&key(b))
        .then_with(|| a.pkg.name.cmp(&b.pkg.name))
        .then_with(|| a.pkg.label.cmp(&b.pkg.label))
}

fn overview(rows: &[Row], evidence: &Json, network_checked: bool) -> Json {
    let mut direct = HashSet::new();
    let mut indirect = HashSet::new();
    let mut network = HashSet::new();
    let mut local = HashSet::new();
    let mut installed = HashSet::new();
    let mut cache = HashSet::new();
    let mut complete =
        evidence["mappings"] == true && (!network_checked || evidence["listeners"] == true);
    for row in rows {
        for entry in &row.evidence {
            if entry.status != Status::Affected {
                continue;
            }
            if row.pkg.exploited.is_some() {
                if entry.kind == CACHE {
                    cache.insert(&row.pkg.label);
                } else if matches!(entry.kind, INSTALLED | AGENT) {
                    installed.insert(&row.pkg.label);
                }
            }
            for p in &entry.exposure.as_ref().unwrap().processes {
                if p.direct() {
                    direct.insert(p.pid);
                } else {
                    indirect.insert(p.pid);
                }
                match p.network {
                    "network" => {
                        network.insert(p.pid);
                    }
                    "loopback" => {
                        local.insert(p.pid);
                    }
                    "unknown" if network_checked => complete = false,
                    _ => {}
                }
            }
        }
    }
    json!({"loaded_processes":direct.len(),"indirect_only_processes":indirect.difference(&direct).count(),
        "network_checked":network_checked,"non_loopback_processes":network_checked.then_some(network.len()),"loopback_only_processes":network_checked.then_some(local.difference(&network).count()),
        "visibility":if complete{"available"}else{"incomplete"},
        "installed_or_configured_kev":installed.len(),"additional_cached_kev":cache.difference(&installed).count()})
}
fn plan(rows: &[Row]) -> Vec<Json> {
    let mut seen = HashSet::new();
    let mut entries = vec![];
    for row in rows {
        for e in &row.evidence {
            if e.status == Status::Affected && e.kind != CACHE {
                entries.push((&row.pkg, e, row.worst_case))
            }
        }
    }
    entries.sort_by_cached_key(|(p, e, _)| rank(p, e));
    let mut out = vec![];
    for (p, e, worst_case) in entries {
        let x = e.exposure.as_ref().unwrap();
        let key = if webui(p, x) {
            (PYPI, "open-webui", "", "")
        } else if !x.formula.is_empty() {
            (BREW, x.formula.as_str(), "", "")
        } else if p.ecosystem == PYPI && !x.application.is_empty() {
            (
                "app",
                x.application.as_str(),
                e.path
                    .rsplit_once("/site-packages/")
                    .map_or(e.path.as_str(), |v| v.0),
                "",
            )
        } else {
            (
                p.ecosystem.as_str(),
                p.name.as_str(),
                x.application.as_str(),
                e.action.unwrap_or(""),
            )
        };
        if !seen.insert(key) {
            continue;
        }
        let tools: BTreeSet<_> = x
            .processes
            .iter()
            .map(|p| p.tool)
            .filter(|n| !n.is_empty())
            .collect();
        let runtimes: BTreeSet<_> = x
            .processes
            .iter()
            .filter(|p| matches!(p.process.as_str(), "node" | "npm" | "python" | "python3"))
            .filter_map(|p| {
                p.executable_version
                    .as_ref()
                    .map(|v| format!("{} {v}", p.process))
            })
            .collect();
        let mut step = json!({"worst_case":worst_case,"package":p.name,"version":e.version,"minimum_fix":e.fix,"remaining":e.other_advisories.len(),
            "application":x.application,"processes":x.processes.len(),"tools":tools,"runtimes":runtimes,
            "condition":p.condition,"confidence":p.confidence,"ecosystem":p.ecosystem,"advisory":p.label,
            "priority":e.priority,"action":e.action,"state":x.state,"network":x.network,"known_exploited":p.exploited.is_some()});
        if let Some(component) = &e.component {
            step["component"] = json!(component);
        }
        out.push(step);
    }
    out
}

#[derive(Default)]
pub struct Filters<'a> {
    pub installed_only: bool,
    pub kev: bool,
    pub package: Option<&'a str>,
    pub min_severity: Option<&'a str>,
    pub exposure: Option<&'a str>,
    pub since: Option<String>,
}
fn remaining(fix: &str, eco: &str, records: &[(Record, Matcher)]) -> BTreeSet<String> {
    let v = Version::parse(eco, fix);
    records
        .iter()
        .filter(|(rec, m)| m.check(rec, v.as_ref()).0 != Status::Outside)
        .map(|(rec, _)| rec.display.clone())
        .collect()
}
pub fn scan<'a>(
    inv: &Inventory,
    db: &'a Catalog,
    query: Option<&str>,
    filter: &Filters,
) -> Result<Report<'a>> {
    let mac = matches!(inv.scope.as_str(), "mac" | "device");
    let mut stats = inv.stats();
    let mut index: BTreeMap<(&str, &str), Vec<&Site>> = BTreeMap::new();
    for site in &inv.sites {
        index.entry((site.eco, &site.name)).or_default().push(site);
    }
    if inv.scope == "mac" {
        let mut covered = HashSet::new();
        let mut formulas: Vec<_> = inv.mac.kegs.iter().collect();
        formulas.sort_by_key(|(_, s)| (&s.name, &s.version));
        let mut list = vec![];
        for (keg, s) in formulas {
            let has = db.has_package(BREW, &s.name)?;
            if has {
                covered.insert(&s.name);
            }
            list.push(json!({"name":s.name,"version":s.version,"advisories":has,"libraries":inv.mac.libraries.get(keg).map_or(0,HashSet::len)}))
        }
        stats["mac"]["mapped_formulas"] = json!(covered.len());
        stats["mac"]["formula_inventory"] = json!(list);
    }
    let mut targets: BTreeMap<(String, String), Vec<Record>> = BTreeMap::new();
    let mut packages = vec![];
    if let Some(id) = query {
        for r in db.by_id(id)? {
            if inv.scope == "mac" || r.eco != BREW {
                targets
                    .entry((r.eco.clone(), r.name.clone()))
                    .or_default()
                    .push(r);
            }
        }
    }
    let mut rows = vec![];
    let mut observed = HashMap::new();
    let mut check = |eco: &str, name: &str, sites: &[&Site], recs: Vec<Record>| -> Result<()> {
        let records = select(recs);
        let mut all = None;
        let mut fixes: HashMap<&str, BTreeSet<String>> = HashMap::new();
        for (record, matcher) in &records {
            let pkg = Package::new(record, db, mac);
            if query.is_some() {
                packages.push(pkg.clone())
            }
            let mut evidence = vec![];
            for &site in sites {
                let (mut status, mut fix) = matcher.check(record, site.parsed.as_ref());
                let component = if mac && status == Status::Affected {
                    component::inspect(record, site)
                } else {
                    None
                };
                if let Some(proof) = &component {
                    status = proof.status;
                    if status != Status::Affected {
                        fix = None;
                    }
                }
                if query.is_none() && status == Status::Outside {
                    continue;
                }
                let mut others = vec![];
                if let Some(fix) = fix {
                    if query.is_some() && all.is_none() {
                        all = Some(select(db.package(eco, name)?))
                    }
                    let affected = fixes
                        .entry(fix)
                        .or_insert_with(|| remaining(fix, eco, all.as_deref().unwrap_or(&records)));
                    others.extend(affected.iter().cloned());
                }
                let mut e = Entry {
                    kind: site.kind,
                    status,
                    version: site.version.clone(),
                    fix: if others.is_empty() && crate::fix::complete(db, eco) {
                        fix.map(str::to_owned)
                    } else {
                        None
                    },
                    path: display(&inv.home, &site.path),
                    agent: site.agent,
                    server: site.server.clone(),
                    other_advisories: others,
                    exposure: None,
                    priority: None,
                    action: None,
                    component,
                };
                if mac {
                    let resource = !record.resource.is_empty();
                    let decoder = name == "brotli" && record.display == DEMO;
                    let key = (std::ptr::from_ref(site), resource, decoder);
                    let x = observed
                        .entry(key)
                        .or_insert_with(|| inv.mac.evidence(&inv.home, site, resource, decoder));
                    e.priority = Some(TIERS[tier(&pkg, &e, x)]);
                    e.action = Some(action(&pkg, &e, x));
                    e.exposure = Some(Arc::clone(x));
                }
                evidence.push(e);
            }
            if evidence.is_empty() {
                continue;
            }
            let key = |e: &Entry| (e.status, rank(&pkg, e), source(e.kind));
            evidence.sort_by(|a, b| {
                key(a)
                    .cmp(&key(b))
                    .then_with(|| a.path.cmp(&b.path))
                    .then_with(|| a.server.cmp(&b.server))
            });
            rows.push(Row {
                worst_case: None,
                pkg,
                status: evidence[0].status,
                evidence,
            });
        }
        Ok(())
    };
    if query.is_some() {
        for ((eco, name), records) in targets {
            let sites = index
                .get(&(eco.as_str(), name.as_str()))
                .map_or(&[][..], Vec::as_slice);
            check(&eco, &name, sites, records)?;
        }
    } else {
        for ((eco, name), sites) in index {
            check(eco, name, &sites, db.package(eco, name)?)?;
        }
    }
    rows.sort_by(sorting);
    if query.is_none() {
        rows.retain_mut(|r| {
            if filter.kev && r.pkg.exploited.is_none()
                || filter
                    .min_severity
                    .is_some_and(|s| severity(&r.pkg.level) > severity(s))
                || filter
                    .package
                    .is_some_and(|p| !r.pkg.name.eq_ignore_ascii_case(p))
                || filter.since.as_ref().is_some_and(|d| r.pkg.published < *d)
            {
                return false;
            }
            if filter.installed_only {
                r.evidence.retain(|e| matches!(e.kind, INSTALLED | AGENT));
                if let Some(first) = r.evidence.first() {
                    r.status = first.status;
                }
            }
            if let Some(mode) = filter.exposure {
                r.evidence.retain(|e| {
                    e.status == Status::Affected
                        && e.exposure.as_ref().is_some_and(|x| {
                            x.processes
                                .iter()
                                .any(|p| mode == "running" || p.network == "network")
                        })
                });
            }
            !r.evidence.is_empty()
        });
    }
    if filter.installed_only {
        rows.sort_by(sorting);
    }
    for row in &mut rows {
        row.status = row.evidence[0].status;
        if row.status == Status::Affected {
            let p = &row.pkg;
            row.worst_case = Some(crate::impact::explain(&p.label, &p.name, &p.id, &p.summary));
        }
    }
    // The JSON status, counts and fix plan describe the same filtered rows.
    let status = if query.is_some() && packages.is_empty() {
        "unsupported"
    } else if let Some(r) = rows.first() {
        r.status.label()
    } else if inv.sites.is_empty() {
        "empty"
    } else if query.is_some() {
        "absent"
    } else {
        "clear"
    };
    let mut counts = [0; 3];
    for row in &rows {
        counts[row.status as usize] += 1
    }
    let counts = json!({"affected":counts[0],"unknown":counts[1],"outside":counts[2]});
    let exposure_summary =
        mac.then(|| overview(&rows, &stats[inv.scope.as_str()], inv.scope == "mac"));
    let fix_plan = mac.then(|| plan(&rows));
    Ok(Report {
        catalog: &db.meta,
        source: "local",
        stats,
        query: query.map(str::to_owned),
        status,
        returned: query.is_none().then_some(rows.len()),
        rows,
        counts,
        packages,
        date: Utc::now().to_rfc3339(),
        exposure_summary,
        fix_plan,
        exposure_filter: filter.exposure.map(str::to_owned),
        daily_warning: None,
    })
}

#[cfg(test)]
mod portable_tests {
    use super::*;
    #[test]
    fn native_module_visibility_is_independent_of_listeners() -> Result<()> {
        use crate::{platform, processes::identity, report};
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?;
        let dir = root.join("node_modules/lodash");
        std::fs::create_dir_all(&dir)?;
        let file = dir.join("package.json");
        let native = dir.join("synthetic.node");
        std::fs::write(&file, r#"{"name":"lodash","version":"4.17.19"}"#)?;
        std::fs::write(&native, b"not executable, synthetic metadata")?;
        let db = Catalog::open(&platform::seed(&root)?)?;
        let mut inv = Inventory::new(root.clone(), "device", false, 0);
        inv.inspect(&file, INSTALLED, "");
        inv.mac.snapshot.files_ok = true;
        inv.mac
            .snapshot
            .mapped
            .entry(native.clone())
            .or_default()
            .insert(41, identity(&native.metadata()?));
        let filter = Filters {
            exposure: Some("running"),
            ..Filters::default()
        };
        let r = scan(&inv, &db, None, &filter)?;
        let summary = r.exposure_summary.as_ref().unwrap();
        assert!(r.stats.get("mac").is_none() && r.stats["device"]["mappings"] == true);
        assert_eq!(summary["visibility"], "available");
        assert_eq!(summary["loaded_processes"], 1);
        assert!(summary["network_checked"] == false && summary["non_loopback_processes"].is_null());
        let body = report::text(
            &r,
            &report::View {
                share: true,
                limit: 3,
                ..Default::default()
            },
        );
        assert!(
            body.contains("native files")
                && !body.contains("No non-loopback")
                && !body.contains("Homebrew installs")
        );
        inv.mac.snapshot.files_ok = false;
        let missing = scan(&inv, &db, None, &filter)?;
        assert_eq!(
            missing.exposure_summary.unwrap()["visibility"],
            "incomplete"
        );
        Ok(())
    }
}
