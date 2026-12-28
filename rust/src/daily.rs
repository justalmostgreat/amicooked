//! Schedule and run the same scanner as a foreground check. No model calls,
//! project commands, repair path, or executable content in the scheduled job.
use crate::{
    Location, Runtime,
    inventory::read_file,
    platform, report,
    scan::{Filters, scan},
    schedule::{ALERT, INCOMPLETE, Native, Scheduler},
    setup,
    versions::Status,
};
use anyhow::{Result, bail, ensure};
use chrono::Utc;
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

#[derive(Subcommand)]
pub enum Daily {
    /// Describe the proposed daily check. Does not scan or schedule
    Preview {
        #[command(flatten)]
        location: Location,
        #[arg(long)]
        quiet: bool,
    },
    /// Schedule the exact approved scope at 9 AM in the current user session
    Enable {
        #[command(flatten)]
        location: Location,
        #[arg(long)]
        quiet: bool,
        #[arg(long)]
        approve: bool,
    },
    /// Display schedule health and last check counts only
    Status,
    /// Repeat the saved scope and share a path-free summary for human review
    Review,
    /// Stop the job and remove the saved scope
    Disable {
        #[arg(long)]
        approve: bool,
    },
    /// Local-only worker used by the scheduler. Requires an enabled schedule
    Run,
}
#[derive(Serialize, Deserialize, PartialEq, Debug, Clone)]
#[serde(deny_unknown_fields)]
struct Config {
    scope: String,
    folders: Vec<PathBuf>,
    depth: u8,
    offline: bool,
    quiet: bool,
    enabled: bool,
}
impl Config {
    fn validate(home: &Path, location: Location, offline: bool, quiet: bool) -> Result<Self> {
        ensure!(
            location.scope.is_some(),
            "Choose the daily scope explicitly"
        );
        let r = Runtime::new(home.into(), None, location, offline)?;
        ensure!(
            r.folders.len() <= 16 && r.folders.iter().all(|p| p != home && !home.starts_with(p)),
            "Choose specific project folders"
        );
        Ok(Self {
            scope: r.scope,
            folders: r.folders,
            depth: r.depth as u8,
            offline,
            quiet,
            enabled: true,
        })
    }
    fn runtime(&self, home: &Path, force_offline: bool) -> Result<Runtime> {
        ensure!(
            self.enabled
                && matches!(
                    self.scope.as_str(),
                    "folders" | "agents" | "standard" | "mac" | "device"
                )
                && self.depth <= 40
                && self.folders.len() <= 16
                && self
                    .folders
                    .iter()
                    .all(|f| f.is_absolute() && !home.starts_with(f)),
            "Daily check is paused or its scope is invalid"
        );
        Runtime::new(
            home.to_owned(),
            None,
            Location {
                scope: Some(self.scope.clone()),
                folder: self.folders.clone(),
                depth: Some(self.depth),
            },
            self.offline || force_offline,
        )
    }
}
#[derive(Serialize, Deserialize, Default)]
struct Last {
    #[serde(default)]
    approved_scope: String,
    checked: String,
    catalog: String,
    update: String,
    packages: usize,
    warnings: usize,
    unresolved: usize,
    issues: usize,
    fresh: usize,
    incomplete: bool,
    #[serde(default)]
    alert: String,
    fingerprints: BTreeSet<String>,
}
fn read<T: for<'a> Deserialize<'a>>(p: &Path) -> Result<T> {
    Ok(serde_json::from_str(&read_file(p, 8_000_000)?)?)
}
fn enable(home: &Path, c: &Config, engine: &impl Scheduler) -> Result<()> {
    let folder = platform::root(home);
    let path = folder.join("daily.json");
    if path.try_exists()? {
        let old: Config = read(&path)?;
        ensure!(
            &old == c && engine.active(home),
            "A different or inactive schedule exists. Review it, then stop it with approval before switching."
        );
        return Ok(());
    }
    let mut paused = c.clone();
    paused.enabled = false;
    platform::write(&path, &serde_json::to_vec(&paused)?, false)?;
    if let Err(e) = engine.install(home) {
        let _ = fs::remove_file(&path);
        return Err(e);
    }
    if let Err(e) = platform::write(&path, &serde_json::to_vec(c)?, true) {
        let _ = engine.uninstall(home);
        return Err(e);
    }
    Ok(())
}
fn disable(home: &Path, engine: &impl Scheduler) -> Result<()> {
    let path = platform::root(home).join("daily.json");
    if !path.try_exists()? {
        return Ok(());
    }
    // Pause before trying to unload. If the scheduler is inaccessible the worker
    // still cannot start another check, and a later retry can complete removal.
    let paused = Config {
        scope: "folders".into(),
        folders: vec![],
        depth: 0,
        offline: true,
        quiet: true,
        enabled: false,
    };
    platform::write(&path, &serde_json::to_vec(&paused)?, true)?;
    engine.uninstall(home)?;
    fs::remove_file(path)?;
    Ok(())
}
fn check(home: &Path, c: &Config, prev: &Last, offline: bool) -> Result<Last> {
    let runtime = c.runtime(home, offline)?;
    let db = crate::update::open_for(home, None, runtime.offline, runtime.scope == "mac", true)?;
    let inv = runtime.inventory();
    let r = scan(&inv, &db, None, &Filters::default())?;
    let mut keys = BTreeSet::new();
    let mut important = BTreeSet::new();
    for row in &r.rows {
        if row.status != Status::Affected {
            continue;
        }
        let p = &row.pkg;
        for e in row.evidence.iter().filter(|e| e.status == Status::Affected) {
            let key = platform::sha(&serde_json::to_vec(&(
                &p.id,
                &p.name,
                &p.ecosystem,
                &e.version,
                &e.kind,
                &e.path,
                &p.level,
                &p.exploited,
                e.exposure.as_ref().map(|x| x.state),
            ))?);
            if p.exploited.is_some()
                || matches!(p.level.as_str(), "high" | "critical")
                || e.exposure.as_ref().is_some_and(|x| x.state == "loaded")
            {
                important.insert(key.clone());
            }
            keys.insert(key);
        }
    }
    let problems = inv.issues.len();
    let incomplete = inv.sites.is_empty()
        || problems > 0
        || matches!(db.meta.refresh.status.as_str(), "partial" | "unavailable");
    let fresh = important.difference(&prev.fingerprints).count();
    if inv.sites.is_empty() {
        keys = prev.fingerprints.clone();
    }
    Ok(Last {
        approved_scope: platform::sha(&serde_json::to_vec(c)?),
        checked: Utc::now().to_rfc3339(),
        catalog: db.meta.date.clone(),
        update: db.meta.refresh.status.clone(),
        packages: inv.sites.len(),
        warnings: r.counts["affected"].as_u64().unwrap_or(0) as usize,
        unresolved: r.stats["unresolved"].as_u64().unwrap_or(0) as usize,
        issues: problems,
        fresh,
        incomplete,
        alert: String::new(),
        fingerprints: keys,
    })
}
fn tick(home: &Path, offline: bool, engine: &impl Scheduler) -> Result<Last> {
    let root = platform::root(home);
    let config = root.join("daily.json");
    let c: Config = read(&config)?;
    ensure!(c.enabled, "Daily checks are off");
    let log = root.join("daily-status.json");
    let lock = root.join("daily.lock");
    ensure!(
        !lock.is_symlink()
            && (!lock.try_exists()? || lock.is_file() && !platform::redirected(&lock)?),
        "Invalid job lock"
    );
    let writer = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .truncate(false)
        .create(true)
        .open(&lock)?;
    writer.try_lock()?;
    ensure!(read::<Config>(&config)? == c, "Schedule changed");
    let approved_scope = platform::sha(&serde_json::to_vec(&c)?);
    let prior = read::<Last>(&log)
        .ok()
        .filter(|last| last.approved_scope == approved_scope)
        .unwrap_or_default();
    let mut next = check(home, &c, &prior, offline).unwrap_or_else(|_| Last {
        approved_scope,
        checked: Utc::now().to_rfc3339(),
        update: "check failed".into(),
        incomplete: true,
        fingerprints: prior.fingerprints.clone(),
        ..Default::default()
    });
    ensure!(read::<Config>(&config)? == c, "Schedule changed");
    let alert = if next.fresh > 0 {
        Some(ALERT)
    } else if next.incomplete && !prior.incomplete {
        Some(INCOMPLETE)
    } else {
        None
    };
    next.alert = if let Some(message) = alert {
        if c.quiet {
            "muted"
        } else if engine.notify(message) {
            "requested"
        } else {
            "unavailable"
        }
    } else {
        "none"
    }
    .into();
    platform::write(&log, &serde_json::to_vec(&next)?, true)?;
    Ok(next)
}
fn status(home: &Path, engine: &impl Scheduler) -> Result<()> {
    let root = platform::root(home);
    let path = root.join("daily.json");
    let mut summary = json!({"enabled":false,"registered":false});
    let mut current = None;
    if path.try_exists()? {
        let config: Config = read(&path)?;
        current = Some(platform::sha(&serde_json::to_vec(&config)?));
        summary = json!({"enabled":config.enabled,"registered":engine.active(home),"scope":config.scope,
          "folders":config.folders.len(),"offline":config.offline,"notifications":!config.quiet,"time":"09:00 local user session"});
    }
    if let Ok(last) = read::<Last>(&root.join("daily-status.json")) {
        let same = current.as_deref() == Some(last.approved_scope.as_str());
        let recent = chrono::DateTime::parse_from_rfc3339(&last.checked).is_ok_and(|t| {
            let age = Utc::now() - t.to_utc();
            age >= chrono::Duration::zero() && age < chrono::Duration::hours(48)
        });
        let mut value = serde_json::to_value(&last)?;
        value.as_object_mut().unwrap().remove("approved_scope");
        value["matches_current_schedule"] = json!(same);
        value["within_48_hours"] = json!(recent);
        value.as_object_mut().unwrap().remove("fingerprints");
        summary["last_run"] = value;
    }
    crate::write_json(&summary)
}
pub fn run(home: &Path, action: Daily, offline: bool) -> Result<()> {
    match action {
        Daily::Preview { location, quiet } => {
            let c = Config::validate(home, location, offline, quiet)?;
            crate::write_json(
                &json!({"preview_only":true,"scope":c.scope,"folders":c.folders.len(),"offline":c.offline,"time":"09:00 local, subject to login and power","notifications":!quiet,"ai_calls":false,"automatic_repairs":false}),
            )
        }
        Daily::Enable {
            location,
            quiet,
            approve,
        } => {
            ensure!(approve, "Get specific permission for a recurring check.");
            setup::verify(home)?;
            let c = Config::validate(home, location, offline, quiet)?;
            enable(home, &c, &Native)?;
            status(home, &Native)
        }
        Daily::Disable { approve } => {
            ensure!(approve, "Confirm removal of daily checks.");
            disable(home, &Native)?;
            status(home, &Native)
        }
        Daily::Run => {
            setup::verify(home)?;
            let last = tick(home, offline, &Native)?;
            if last.update == "check failed" {
                bail!("Daily check failed. Review the saved scope.")
            }
            Ok(())
        }
        Daily::Review => {
            let c: Config = read(&platform::root(home).join("daily.json"))?;
            let runtime = c.runtime(home, offline)?;
            let db = runtime.database(false)?;
            let inv = runtime.inventory();
            let report = scan(&inv, &db, None, &Filters::default())?;
            println!(
                "{}",
                report::text(
                    &report,
                    &report::View {
                        limit: 5,
                        share: true,
                        ..Default::default()
                    }
                )
            );
            Ok(())
        }
        Daily::Status => status(home, &Native),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    #[derive(Default)]
    struct Fake {
        on: Cell<bool>,
        fail: Cell<bool>,
        alerts: Cell<u32>,
    }
    impl Scheduler for Fake {
        fn install(&self, _: &Path) -> Result<()> {
            ensure!(!self.fail.get(), "blocked");
            self.on.set(true);
            Ok(())
        }
        fn uninstall(&self, _: &Path) -> Result<()> {
            ensure!(!self.fail.get(), "blocked");
            self.on.set(false);
            Ok(())
        }
        fn active(&self, _: &Path) -> bool {
            self.on.get()
        }
        fn notify(&self, alert: &str) -> bool {
            assert!([ALERT, INCOMPLETE].contains(&alert));
            self.alerts.set(self.alerts.get() + 1);
            true
        }
    }
    #[test]
    fn guarded_daily_lifecycle() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let home = temp.path().canonicalize()?;
        let project = home.join("project");
        fs::create_dir(&project)?;
        let file = project.join("composer.lock");
        let sample = r#"{"packages":[{"name":"guzzlehttp/guzzle","version":"7.4.3"}]}"#;
        fs::write(&file, sample)?;
        let cfg = Config::validate(
            &home,
            Location {
                scope: Some("folders".into()),
                folder: vec![project.clone()],
                depth: None,
            },
            true,
            false,
        )?;
        let os = Fake::default();
        assert!(tick(&home, false, &os).is_err());
        os.fail.set(true);
        assert!(enable(&home, &cfg, &os).is_err());
        assert!(!platform::root(&home).join("daily.json").exists());
        os.fail.set(false);
        enable(&home, &cfg, &os)?;
        enable(&home, &cfg, &os)?;
        assert!(os.active(&home));
        let mut switch = cfg.clone();
        switch.offline = false;
        assert!(enable(&home, &switch, &os).is_err());
        let first = tick(&home, false, &os)?;
        assert!(first.fresh > 0 && first.warnings > 0 && first.update == "offline");
        assert_eq!(tick(&home, false, &os)?.fresh, 0);
        assert_eq!(os.alerts.get(), 1);
        let raw = fs::read_to_string(platform::root(&home).join("daily-status.json"))?;
        assert!(!raw.contains("guzzle") && !raw.contains("project") && !raw.contains("7.4.3"));
        assert_eq!(fs::read_to_string(&file)?, sample);
        fs::write(&file, sample.replace("7.4.3", "7.19.2"))?;
        assert_eq!(tick(&home, false, &os)?.warnings, 0);
        fs::write(&file, sample)?;
        assert!(tick(&home, false, &os)?.fresh > 0);
        assert_eq!(os.alerts.get(), 2);
        fs::rename(&project, home.join("renamed"))?;
        assert_eq!(tick(&home, false, &os)?.update, "check failed");
        assert_eq!(os.alerts.get(), 3);
        os.fail.set(true);
        assert!(disable(&home, &os).is_err());
        assert!(tick(&home, false, &os).is_err());
        os.fail.set(false);
        disable(&home, &os)?;
        disable(&home, &os)?;
        assert!(!os.active(&home));
        assert!(tick(&home, false, &os).is_err());
        fs::rename(home.join("renamed"), &project)?;
        let mut quiet = cfg.clone();
        quiet.quiet = true;
        enable(&home, &quiet, &os)?;
        let first = tick(&home, false, &os)?;
        assert!(first.fresh > 0 && first.alert == "muted");
        assert_eq!(os.alerts.get(), 3);
        disable(&home, &os)?;
        Ok(())
    }
}
