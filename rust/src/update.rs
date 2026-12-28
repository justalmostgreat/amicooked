//! Fetch feeds before inventory. The selected packages and any requested advisory ID stay local.
use crate::{catalog::Catalog, catalog_path, settings};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    os::unix::process::CommandExt,
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};
use wait_timeout::ChildExt;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Refresh {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<String>,
    #[serde(default)]
    pub failed: Vec<String>,
    #[serde(default)]
    pub pending: BTreeMap<String, u32>,
    #[serde(default)]
    pub refreshed: Vec<String>,
}
impl Refresh {
    pub fn state(s: &str) -> Self {
        Self {
            status: s.into(),
            checked_at: None,
            failed: vec![],
            pending: BTreeMap::new(),
            refreshed: vec![],
        }
    }
    pub fn message(&self) -> String {
        match self.status.as_str() {
            "updated" => "Checked all four public feeds and refreshed the local catalog.".into(),
            "unchanged" => "Checked all four public feeds. No catalog changes.".into(),
            "partial" => {
                let mut parts = vec![];
                if !self.failed.is_empty() {
                    parts.push(format!("unavailable feeds ({})", self.failed.join(", ")))
                }
                for (k, n) in &self.pending {
                    parts.push(format!("{k} has {n} changes pending"))
                }
                format!(
                    "Partial update · {}. Newer warnings may be missing. Retry the check to catch up.",
                    parts.join(" · ")
                )
            }
            "offline" => {
                "Offline by request. Using saved warnings. Newer issues may be missing.".into()
            }
            "pinned" => "Using the selected catalog offline. Newer warnings may be missing.".into(),
            "no_runtime"=>"Apple developer tools unavailable. Using saved warnings. Newer issues may be missing.".into(),
            _ => "Update unavailable. Using saved warnings. Newer issues may be missing.".into(),
        }
    }
}

fn attempt(seed: &Path, home: &Path) -> Option<Refresh> {
    // Do not invoke the Python installation stub on a Mac without Apple developer tools.
    if !Command::new("/usr/bin/xcode-select")
        .arg("--print-path")
        .current_dir("/")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?
        .success()
    {
        return Some(Refresh::state("no_runtime"));
    }
    // The helper is part of this binary. Never load downloaded code or user site packages.
    let mut child = Command::new("/usr/bin/python3")
        .args(["-ISB", "-c", include_str!("refresh.py")])
        .arg(seed.canonicalize().ok()?)
        .arg(settings(home))
        .current_dir("/")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("LC_ALL", "en_US.UTF-8")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .ok()?;
    let result = child.wait_timeout(Duration::from_secs(29));
    if !matches!(result, Ok(Some(_))) {
        // SAFETY: the unreaped child is the leader of the isolated updater process group.
        unsafe {
            libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL);
        }
        let _ = child.wait();
        return None;
    }
    let out = child.wait_with_output().ok()?;
    if !out.status.success() {
        return None;
    }
    serde_json::from_slice(&out.stdout).ok()
}

pub fn open(home: &Path, pinned: Option<&Path>, offline: bool) -> Result<Catalog> {
    if let Some(path) = pinned {
        let mut db = Catalog::open(path)?;
        db.meta.refresh = Refresh::state("pinned");
        return Ok(db);
    }
    let seed = catalog_path(home, None, false)?;
    let mut state = if offline {
        Refresh::state("offline")
    } else {
        attempt(&seed, home).unwrap_or_else(|| Refresh::state("unavailable"))
    };
    let path = if state.refreshed.is_empty() {
        seed
    } else {
        catalog_path(home, None, false)?
    };
    let mut db = match Catalog::open(&path) {
        Ok(db) => db,
        Err(_) => {
            state = Refresh::state("unavailable");
            Catalog::open(&catalog_path(home, None, true)?)?
        }
    };
    if !state.refreshed.is_empty() && path != settings(home).join("catalog.sqlite") {
        state = Refresh::state("unavailable")
    }
    db.meta.refresh = state;
    Ok(db)
}
