//! A one-folder, one-refresh, path-free decision card. The same catalog and
//! ranked evidence drive the result and the preview. No recheck or scheduler
//! action is implicit in displaying the choices.
use crate::{
    Location, Runtime,
    catalog::Catalog,
    fix, impact,
    inventory::{INSTALLED, PROJECT, display},
    scan::{Filters, Report, scan},
    versions::Status,
};
use anyhow::{Result, ensure};
use serde_json::{Value as Json, json};
use std::{
    collections::BTreeSet,
    env,
    path::{Path, PathBuf},
};

pub fn project(home: &Path, folder: PathBuf, offline: bool) -> Result<Runtime> {
    let r = Runtime::new(
        home.into(),
        None,
        Location {
            scope: Some("folders".into()),
            folder: vec![folder],
            depth: None,
        },
        offline,
    )?;
    ensure!(
        r.folders.len() == 1 && !home.starts_with(&r.folders[0]),
        "Choose a specific project, never the entire account"
    );
    Ok(r)
}

fn plural(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}
fn safe(raw: &str) -> &str {
    if raw.is_empty()
        || raw.len() > 100
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~-+/@!".contains(&b))
    {
        "unavailable"
    } else {
        raw
    }
}
fn coverage(r: &Report) -> String {
    let state = &r.catalog.refresh;
    let day = |v: &str| v.get(..10).unwrap_or("date unavailable").to_owned();
    let saved = day(&r.catalog.date);
    match state.status.as_str() {
        "unchanged" | "updated" => format!(
            "Public lists checked {} UTC",
            day(state.checked_at.as_deref().unwrap_or(""))
        ),
        "offline" => format!("Offline · saved {saved} UTC · newer warnings may be missing"),
        "partial" => format!(
            "Some lists incomplete · oldest saved list {saved} UTC · newer warnings may be missing"
        ),
        _ => format!("Update unavailable · saved {saved} UTC · newer warnings may be missing"),
    }
}
fn tracked_leaf(raw: &str) -> &str {
    let leaf = raw.rsplit(['/', '\\']).next().unwrap_or("");
    match leaf {
        "package.json"
        | "composer.json"
        | "composer.lock"
        | "requirements.txt"
        | "package-lock.json"
        | "npm-shrinkwrap.json"
        | "poetry.lock"
        | "uv.lock"
        | "Pipfile.lock" => leaf,
        _ => "project metadata",
    }
}
fn card(r: &Report, db: &Catalog, home: &Path, root: &Path, quick: bool) -> Result<Json> {
    let affected = r.counts["affected"].as_u64().unwrap_or(0) as usize;
    let unknown = r.counts["unknown"].as_u64().unwrap_or(0) as usize;
    let total = r.stats["unique"].as_u64().unwrap_or(0) as usize;
    let gaps = r.stats["unresolved"].as_u64().unwrap_or(0) as usize;
    let skipped = r.stats["issues"].as_array().map_or(0, Vec::len);
    let packages = r
        .rows
        .iter()
        .filter(|row| row.status == Status::Affected)
        .map(|row| (&row.pkg.ecosystem, &row.pkg.name))
        .collect::<BTreeSet<_>>()
        .len();
    let mut details = vec![];
    if skipped > 0 {
        details.push(plural(skipped, "read error"));
    }
    if gaps > 0 {
        details.push(format!("{} unresolved", plural(gaps, "version")));
    }
    if unknown > 0 && gaps == 0 {
        details.push(format!("{} unresolved", plural(unknown, "warning")));
    }
    let mut footer = coverage(r);
    if !details.is_empty() {
        footer.push_str(&format!(" · {}", details.join(" · ")));
    }
    let mut out = json!({"scope":"one project","packages_checked":total,"affected_packages":packages,"warnings":affected,
        "unresolved_versions":gaps,"unresolved_warnings":unknown,"skipped":skipped,"refresh":db.meta.refresh,"catalog_date":db.meta.date,
        "change":null,"evidence":null,"impact_source":null,"project_changed":false});
    let current = matches!(db.meta.refresh.status.as_str(), "updated" | "unchanged");
    let (state, headline, body) = if let Some(row) =
        r.rows.iter().find(|row| row.status == Status::Affected)
    {
        let p = &row.pkg;
        let e = &row.evidence[0];
        let version = e.version.as_deref().map(safe).unwrap_or("unknown");
        let name = if p.name == "guzzlehttp/guzzle" {
            "Guzzle"
        } else {
            safe(&p.name)
        };
        let filename = tracked_leaf(&e.path);
        let spot = if e.kind == INSTALLED {
            "An installed copy was found.".to_owned()
        } else if e.kind == PROJECT {
            format!("Listed in `{filename}`.")
        } else {
            "A copy was found.".to_owned()
        };
        let risk = r
            .rows
            .iter()
            .filter(|v| {
                v.status == Status::Affected
                    && v.pkg.name == p.name
                    && v.pkg.ecosystem == p.ecosystem
                    && v.evidence.iter().any(|item| {
                        item.status == Status::Affected
                            && item.version == e.version
                            && item.path == e.path
                            && item.kind == e.kind
                    })
            })
            .find(|v| v.worst_case.is_some_and(|s| s != impact::UNKNOWN))
            .unwrap_or(row);
        let worst = risk.worst_case.unwrap_or(impact::UNKNOWN);
        out["impact_source"] = json!(safe(&risk.pkg.label));
        out["evidence"] = json!({"package":safe(&p.name),"ecosystem":p.ecosystem,"version":version,"kind":e.kind,"file":filename});
        let count = if packages > 1 {
            format!(
                "{} across {} · first priority",
                plural(affected, "warning"),
                plural(packages, "package")
            )
        } else {
            format!("{} · 1 package", plural(affected, "warning"))
        };
        let confirmed = fix::complete(db, &p.ecosystem);
        let mut change = None;
        if confirmed
            && e.kind == PROJECT
            && skipped == 0
            && matches!(
                filename,
                "composer.json" | "package.json" | "requirements.txt"
            )
            && display(home, &root.join(filename)) == e.path
            && let Ok(Some(c)) = fix::first(root, db, &p.ecosystem, &p.name, version)
            && c["file"] == filename
        {
            change = Some(c);
        }
        let proof = format!("{spot} No proof it ran or anyone got in.");
        let rows = format!("|---|---|\n| **Worst case** | {worst} |\n| **Evidence** | {proof} |");
        if let Some(c) = change {
            let to = safe(c["to"].as_str().unwrap_or(""));
            let matching = c["matching_warnings"].as_u64().unwrap_or(0) as usize;
            let gain = if matching == affected {
                "Addresses these warnings".into()
            } else {
                format!("Addresses {} for this version", plural(matching, "warning"))
            };
            let trade = if c["published_release_in_snapshot"] == true {
                "Only the file changes. Test before installing. The update could break the app."
            } else {
                "Only the file changes. Verify the release and test it. The app could break."
            };
            let label = if current {
                "UPDATE RECOMMENDED"
            } else {
                "REVIEW THIS UPDATE"
            };
            let next = if quick {
                let check = if c["published_release_in_snapshot"] == true {
                    "I’d update before launch. Test first. The app could break."
                } else {
                    "Confirm the release exists and test it first. It could break the app."
                };
                format!("| **My call** | {check} |")
            } else {
                format!(
                    "| **Trade-off** | {trade} |\n\n**A · Edit `{filename}` and recheck (recommended)**  \n{gain} in the file. Undo available.\n\n**B · Keep `{version}`**  \nNo change. Warnings remain."
                )
            };
            let text =
                format!("| **`{name}`** | **`{version}` → `{to}`** · {count} |\n{rows}\n{next}");
            out["change"] = c;
            ("update", label, text)
        } else {
            let (state, label, action) = if !confirmed {
                (
                    "incomplete",
                    "HOLD THE EDIT",
                    "Check the public lists again before choosing a version. A guess could leave warnings in place.",
                )
            } else if skipped > 0 {
                (
                    "incomplete",
                    "CHECK THE SKIPPED FILES",
                    "Resolve the read errors first. An update could miss a dependency.",
                )
            } else if e.kind == INSTALLED {
                (
                    "manual",
                    "UPDATE THE INSTALLED COPY",
                    "Review the app’s package manager first. Editing a version file alone would leave this copy in place.",
                )
            } else if filename.ends_with(".lock")
                || filename.ends_with("-lock.json")
                || filename == "npm-shrinkwrap.json"
            {
                (
                    "manual",
                    "REVIEW THE LOCKFILE",
                    "Plan the update with the project’s package manager. A hand edit could put other versions out of sync.",
                )
            } else {
                (
                    "manual",
                    "REVIEW BEFORE EDITING",
                    "Check the project’s version rules first. I couldn’t verify a single change that covers the warnings.",
                )
            };
            (
                state,
                label,
                format!(
                    "| **`{name}`** | **`{version}`** · {count} |\n{rows}\n| **I recommend** | {action} |"
                ),
            )
        }
    } else if skipped > 0 {
        (
            "incomplete",
            "CHECK THE SKIPPED FILES",
            format!(
                "**{}** · {} checked\n\nResolve the read errors and recheck this project. An unread file could hide a warning.",
                plural(skipped, "read error"),
                plural(total, "version")
            ),
        )
    } else if total == 0 {
        ("empty","NO SUPPORTED PACKAGES FOUND","Open the folder with the app’s dependency files and check there. I can’t judge this project from an empty result.".to_owned())
    } else if unknown > 0 && gaps == 0 {
        ("incomplete","REVIEW THE WARNING","**No confirmed match.** I couldn’t read every affected version range. Review the original warning before relying on this result.".to_owned())
    } else if gaps > 0 {
        ("incomplete","EXACT VERSIONS NEEDED","**No confirmed match.** Check the exact versions in a lockfile or an installed copy. A version range can include both affected and unaffected releases.".to_owned())
    } else if !current && db.meta.refresh.status != "offline" {
        (
            "incomplete",
            "PUBLIC CHECK INCOMPLETE",
            format!(
                "**No matches in saved data** · {} checked\n\nRecheck when the public lists are available. New warnings could change the result.",
                plural(total, "version")
            ),
        )
    } else {
        (
            "clear",
            "NO MATCHES FOUND",
            format!(
                "**{} checked** · this project only\n\nI’d leave the files alone. No known warning matched the versions I could read. This check can miss new issues and unsupported software.",
                plural(total, "version")
            ),
        )
    };
    out["state"] = json!(state);
    let mode = if quick {
        " · No edits or installation"
    } else {
        ""
    };
    out["card"] = json!(format!(
        "**AM I AFFECTED? · {headline}**\n\n{body}\n\n*{footer}{mode}*\n\n**Details for nerds/agents** · Reply `Details`"
    ));
    // Save only bounded, path-free fields for the optional follow-up.
    // The client can expand the original result without a second scan.
    let examples = r
        .rows
        .iter()
        .filter(|row| row.status == Status::Affected)
        .take(25)
        .map(|row| json!([safe(&row.pkg.name), safe(&row.pkg.label)]))
        .collect::<Vec<_>>();
    out["details"] = json!({
        "checked_versions":total, "warnings":affected, "affected_packages":packages,
        "unresolved_versions":gaps,"unresolved_warnings":unknown,"read_errors":skipped,
        "evidence":out["evidence"],"worst_case_source":out["impact_source"],
        "matched_ids":examples, "more_matches":affected.saturating_sub(examples.len()),
        "source_status":db.meta.refresh,"oldest_list":db.meta.date,
        "target_checked_in_release_snapshot":out["change"]["published_release_in_snapshot"],
        "warnings_addressed_in_file":out["change"].get("matching_warnings"),
        "method":"Local version comparison. No application code, exploit tests or compatibility tests run."
    });
    Ok(out)
}

/// Isolate the cache and updates from any installed version. Use the actual
/// account for folder boundaries and path redaction, never as a write target.
pub fn quick(home: &Path, offline: bool, as_json: bool) -> Result<()> {
    let root = env::current_dir()?.canonicalize()?;
    let runtime = project(home, root.clone(), offline)?;
    let tmp = env::temp_dir().canonicalize()?;
    ensure!(
        !tmp.starts_with(&root),
        "Choose a project folder outside the temporary workspace root"
    );
    let scratch = tempfile::Builder::new()
        .prefix("amiaffected-check-")
        .tempdir_in(tmp)?;
    let out = {
        let db = crate::update::open(scratch.path(), None, offline, false)?;
        let inv = runtime.inventory();
        let report = scan(&inv, &db, None, &Filters::default())?;
        card(&report, &db, home, &root, true)?
    };
    scratch.close()?;
    if as_json {
        crate::write_json(&json!({"card":out["card"], "details":out["details"]}))
    } else {
        println!("{}", out["card"].as_str().unwrap_or_default());
        Ok(())
    }
}

pub fn run(runtime: Runtime, as_json: bool, setup: Option<Json>) -> Result<()> {
    let db = runtime.database(false)?;
    let inv = runtime.inventory();
    let r = scan(&inv, &db, None, &Filters::default())?;
    let mut result = card(&r, &db, &runtime.home, &runtime.folders[0], false)?;
    if let Some(info) = setup {
        result["setup"] = info;
    }
    if as_json {
        crate::write_json(&result)
    } else {
        println!("{}", result["card"].as_str().unwrap_or_default());
        Ok(())
    }
}
