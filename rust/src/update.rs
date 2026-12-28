//! Fetch feeds before inventory. The selected packages and any requested advisory ID stay local.
use crate::{catalog::Catalog, catalog_path, settings};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path};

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
    /// Providers that confirmed their saved list is current without a rewrite.
    #[serde(default)]
    pub unchanged: Vec<String>,
    /// Counts of active records verified directly after leaving the bulk index.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub verified_by_id: BTreeMap<String, u32>,
    #[serde(default)]
    pub sources: Vec<String>,
}
impl Refresh {
    pub fn state(s: &str) -> Self {
        Self {
            status: s.into(),
            checked_at: None,
            failed: vec![],
            pending: BTreeMap::new(),
            refreshed: vec![],
            unchanged: vec![],
            verified_by_id: BTreeMap::new(),
            sources: vec![],
        }
    }
    pub fn message(&self) -> String {
        match self.status.as_str() {
            "updated" => format!(
                "Checked {}. Refreshed the local catalog.",
                self.sources.join(", ")
            ),
            "unchanged" => format!("Checked {}. No catalog changes.", self.sources.join(", ")),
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
            _ => "Update unavailable. Using saved warnings. Newer issues may be missing.".into(),
        }
    }
}

pub fn open(home: &Path, pinned: Option<&Path>, offline: bool, brew: bool) -> Result<Catalog> {
    open_for(home, pinned, offline, brew, false)
}

pub fn open_for(
    home: &Path,
    pinned: Option<&Path>,
    offline: bool,
    brew: bool,
    daily: bool,
) -> Result<Catalog> {
    if let Some(path) = pinned {
        let mut db = Catalog::open(path)?;
        db.meta.refresh = Refresh::state("pinned");
        return Ok(db);
    }
    let seed = catalog_path(home, None, false)?;
    let mut state = if offline {
        Refresh::state("offline")
    } else {
        crate::feed::refresh(&seed, home, brew, daily)
            .unwrap_or_else(|_| Refresh::state("unavailable"))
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
    if !brew {
        // A Mac-only archive can be older without making an npm/PHP project
        // stale. Show the oldest saved check among the relevant providers.
        if let Ok(t)=db.db.query_row("SELECT checked FROM feed_state WHERE name!='Homebrew' ORDER BY julianday(checked) LIMIT 1",[],|r|r.get::<_,String>(0))
             && chrono::DateTime::parse_from_rfc3339(&t).is_ok(){db.meta.date=t;}
    }
    db.meta.refresh = state;
    Ok(db)
}
