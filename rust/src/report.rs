//! Allowlisted fields for assistant and screen sharing. Only full local reports include paths.
use crate::{
    catalog::{self, Catalog},
    inventory::{AGENT, CACHE, PROJECT, Str},
    scan::{Entry, Report},
    versions::Status,
};
use anyhow::Result;
use serde_json::{Value as Json, json};
use std::{collections::HashSet, fmt::Write};

pub fn day(value: &str) -> &str {
    value.get(..10).unwrap_or("unknown")
}
fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| {
            !c.is_control() && !matches!(*c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
        })
        .take(350)
        .collect()
}
fn version(v: Option<&str>) -> &str {
    v.filter(|v| {
        !v.is_empty()
            && v.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"+.=_!-".contains(&c))
    })
    .unwrap_or("unknown")
}
pub fn agents(stats: &Json, private: bool) -> String {
    let mut lines = Vec::new();
    if let Some(settings) = stats["agents"].as_array() {
        lines.push(format!(
            "{} AI server settings · {} scan warnings",
            settings.len(),
            stats["issues"].as_array().map_or(0, Vec::len)
        ));
        for row in settings.iter().take(100) {
            let agent = row["agent"].as_str().unwrap_or("");
            let server = if private {
                format!(" · {}", clean(row["server"].as_str().unwrap_or("")))
            } else {
                String::new()
            };
            let name = row["name"].as_str().unwrap_or("No mapped package");
            let state = if let Some(v) = row["version"].as_str() {
                version(Some(v))
            } else {
                row["state"].as_str().unwrap_or("Unknown")
            };
            lines.push(format!("{agent}{server} · {name} · {state}"))
        }
    }
    lines.join("\n")
}
pub fn news(db: &Catalog, limit: usize) -> Result<Json> {
    let mut records = catalog::select(db.recent((limit * 3).max(400))?);
    records.sort_by(|a, b| b.0.published.cmp(&a.0.published));
    let items=records.into_iter().take(limit).map(|(r,_)|json!({"id":r.id,"label":r.display,"name":r.name,"level":r.level,"ecosystem":r.eco,
        "summary":r.summary,"published":r.published,"affected":r.describe(),"exploited":db.known.get(&r.display)})).collect::<Vec<_>>();
    Ok(json!({"catalog":db.meta,"news":items}))
}
pub fn news_text(data: &Json) -> String {
    let mut lines = vec![format!(
        "Public catalog from {} · no local inventory check",
        day(data["catalog"]["date"].as_str().unwrap_or(""))
    )];
    if let Ok(state) =
        serde_json::from_value::<crate::update::Refresh>(data["catalog"]["refresh"].clone())
    {
        lines.push(state.message());
    }
    for item in data["news"].as_array().into_iter().flatten() {
        let f = |k: &str| item[k].as_str().unwrap_or("");
        lines.push(clean(&format!(
            "{} · {} · {} {} · {}",
            day(f("published")),
            f("label"),
            f("ecosystem"),
            f("name"),
            f("level")
        )))
    }
    lines.join("\n")
}
fn state(e: &Entry) -> Str {
    match e.exposure.as_deref().map_or(e.kind, |x| x.state) {
        "environment" => "Active environment, import unverified",
        "loaded" => "Loaded",
        CACHE => "Cached",
        AGENT => "Configured",
        PROJECT => "Declared",
        _ => "Installed",
    }
}
#[derive(Default, Clone)]
pub struct View {
    pub limit: usize,
    pub share: bool,
    pub private: bool,
    pub prompt: bool,
    pub brief: bool,
    pub all: bool,
}
pub fn text(report: &Report, view: &View) -> String {
    let mut lines = vec![];
    let stats = &report.stats;
    let scope = stats["scope"].as_str().unwrap_or("standard");
    let affected = report.rows.iter().any(|r| r.status == Status::Affected);
    let status = if report.query.is_some() || report.status == "empty" {
        report.status
    } else if report.rows.is_empty() {
        "no matches"
    } else if affected {
        "affected"
    } else {
        "unknown"
    };
    let title = match status {
        "affected"
            if report
                .rows
                .iter()
                .flat_map(|r| &r.evidence)
                .filter(|e| e.status == Status::Affected)
                .all(|e| e.kind == CACHE) =>
        {
            "Affected versions found only in cache"
        }
        "affected"
            if report
                .rows
                .iter()
                .flat_map(|r| &r.evidence)
                .filter(|e| e.status == Status::Affected)
                .all(|e| e.component.as_ref().is_some_and(|c| c.server_only())) =>
        {
            "Affected server module found. Server use is unverified."
        }
        "affected" => "Affected versions found",
        "unknown" => "Needs verification",
        "outside"
            if report
                .rows
                .iter()
                .flat_map(|r| &r.evidence)
                .any(|e| e.component.is_some()) =>
        {
            "No affected component found for this advisory"
        }
        "outside" => "Observed versions are outside the affected range",
        "unsupported" => "No usable advisory for a supported package",
        "absent" => "No matching package in the checked locations",
        "empty" => "No supported packages found",
        _ => "No matches in this view. Check coverage and the catalog date.",
    };
    if view.share {
        lines.push(format!(
            "Am I Affected?    /    {} SCAN    /    LOCAL MATCHING",
            scope.to_uppercase()
        ));
        lines.push("─".repeat(72));
    }
    lines.push(if let Some(id) = &report.query {
        format!("{id} · {title}")
    } else {
        title.into()
    });
    let stamp = day(&report.catalog.date);
    lines.push(format!(
        "{} distinct package records · {scope} scope · Local catalog {stamp}",
        stats["unique"]
    ));
    lines.push(report.catalog.refresh.message());
    if let Some(info) = &report.exposure_summary {
        let m = &stats["mac"];
        if scope == "mac" {
            lines.push(format!(
                "{} Homebrew installs · {} formula names with advisory data",
                m["formulas"], m["mapped_formulas"]
            ));
        } else {
            lines.push("Limited to visible native files from supported npm and Python installations. Script execution, Windows updates, Linux system packages and network exposure are outside this check.".into());
        }
        if report.query.is_none() {
            lines.push(format!(
                "{} known-exploited CVEs in installs or settings · {} more in cache",
                info["installed_or_configured_kev"], info["additional_cached_kev"]
            ));
        }
        lines.push(format!(
            "Matched processes · {} direct loads · {} indirect only",
            info["loaded_processes"], info["indirect_only_processes"]
        ));
        if scope != "mac" {
            if info["visibility"] != "available" {
                lines.push("Only part of the running software could be checked.".into());
            }
        } else if info["non_loopback_processes"] != 0 {
            lines.push(format!(
                "{} listening beyond loopback. Reachability is unverified.",
                info["non_loopback_processes"]
            ))
        } else if info["visibility"] == "available" {
            lines.push("No non-loopback TCP listener observed on matched processes.".into())
        }
        if scope == "mac" && info["visibility"] != "available" {
            lines.push("Limited process visibility. Network exposure is uncertain.".into())
        }
        if scope == "mac" && m["helper_labels"] != true {
            lines.push("Some helper labels are unavailable.".into())
        }
        if scope == "mac" && report.catalog.homebrew == 0 {
            lines.push("Homebrew advisory data is unavailable.".into())
        }
    }
    if view.brief && affected && report.fix_plan.as_ref().is_some_and(|p| !p.is_empty()) {
        for (i, task) in report
            .fix_plan
            .as_ref()
            .unwrap()
            .iter()
            .take(view.limit)
            .enumerate()
        {
            let v = |k: &str| task[k].as_str().unwrap_or("");
            lines.push(format!(
                "\n{}. {} · {} {} ({}) · {}",
                i + 1,
                v("priority"),
                v("package"),
                version(task["version"].as_str()),
                v("ecosystem"),
                v("advisory")
            ));
            if !v("worst_case").is_empty() {
                lines.push(format!("   What could happen · {}", v("worst_case")));
            }
            lines.push(format!("   {}", v("action")));
            if task["remaining"] != 0 {
                lines.push(format!(
                    "   Hold this update. {} warnings still match or need review.",
                    task["remaining"]
                ))
            }
        }
    } else {
        let mut seen = HashSet::new();
        let mut shown = 0;
        for row in &report.rows {
            let p = &row.pkg;
            let first = &row.evidence[0];
            let formula = first.exposure.as_ref().map_or("", |x| x.formula.as_str());
            let key = if view.share && !formula.is_empty() {
                ("Homebrew", formula)
            } else {
                (p.ecosystem.as_str(), p.name.as_str())
            };
            if !view.all && !seen.insert(key) {
                continue;
            }
            if shown >= view.limit {
                break;
            }
            shown += 1;
            let severity = p.level.to_ascii_uppercase();
            let suffix = if p.exploited.is_some() && !view.share {
                " · known exploited"
            } else {
                ""
            };
            if view.share {
                let name = if p.name.len() <= 45
                    && p.name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"@_./~+-".contains(&b))
                {
                    p.name.as_str()
                } else {
                    "Package"
                };
                let label = if p.label.starts_with("CVE-") || p.label.starts_with("GHSA-") {
                    clean(&p.label)
                } else {
                    "Package advisory".into()
                };
                lines.push(format!(
                    "\n{shown}. {name} {} ({}) · {label} · {severity}",
                    version(first.version.as_deref()),
                    p.ecosystem
                ));
            } else {
                lines.push(clean(&format!(
                    "{shown}. {} ({}) · {} · {severity}{suffix}",
                    p.name, p.ecosystem, p.label
                )));
            }
            let mut distinct = HashSet::new();
            for e in &row.evidence {
                let mut detail = format!(
                    "   {} {} · {}",
                    state(e),
                    version(e.version.as_deref()),
                    e.status.label()
                );
                if view.share {
                    detail = format!("   {} · {}", state(e), e.status.label());
                }
                if let Some(component) = &e.component {
                    detail = format!("   {}", state(e));
                    if !view.share {
                        let _ = write!(detail, " {}", version(e.version.as_deref()));
                    }
                    let _ = write!(detail, " · {}", component.name);
                    if let Some(v) = component.version.as_deref() {
                        let _ = write!(detail, " {}", version(Some(v)));
                    }
                    let _ = write!(detail, " · {}", component.reason);
                }
                if let Some(v) = e.fix.as_deref() {
                    let _ = write!(
                        detail,
                        " · Boundary for this warning only {}",
                        version(Some(v))
                    );
                }
                if !e.other_advisories.is_empty() {
                    let _ = write!(
                        detail,
                        " · Update withheld. {} warnings remain or need review",
                        e.other_advisories.len()
                    );
                }
                if let Some(x) = &e.exposure
                    && !x.processes.is_empty()
                {
                    let _ = write!(
                        detail,
                        " · {} processes · TCP {}",
                        x.processes.len(),
                        x.network
                    );
                    if !view.share {
                        let tools = x
                            .processes
                            .iter()
                            .map(|p| p.tool)
                            .filter(|s| !s.is_empty())
                            .collect::<std::collections::BTreeSet<_>>();
                        for t in tools {
                            let _ = write!(detail, " · {t}");
                        }
                    }
                }
                if view.private {
                    let _ = write!(detail, " · {}", clean(&e.path));
                    if !e.agent.is_empty() {
                        let _ = write!(detail, " · {} / {}", e.agent, clean(&e.server));
                    }
                }
                if distinct.insert(detail.clone()) {
                    lines.push(detail)
                }
                if view.share || distinct.len() >= 8 {
                    break;
                }
            }
            if let Some(worst) = row.worst_case {
                let context = match first.kind {
                    CACHE => "Only a stored copy was seen here. ",
                    PROJECT => "First check whether the project uses this copy. ",
                    AGENT => "A setting alone does not prove the tool ran. ",
                    _ => "",
                };
                lines.push(format!("   What could happen · {context}{worst}"));
            }
            if let Some(action) = first
                .action
                .filter(|a| !a.is_empty() && (!view.share || shown == 1))
            {
                lines.push(format!("   {action}"))
            }
            if let Some(condition) = p
                .condition
                .filter(|c| !c.is_empty() && (!view.share || shown == 1))
            {
                lines.push(format!("   {condition}"))
            }
        }
    }
    if report.rows.is_empty() {
        for p in report.packages.iter().take(5) {
            lines.push(clean(&format!(
                "{} ({}) · {}",
                p.name, p.ecosystem, p.affected
            )))
        }
    }
    if view.prompt && affected {
        lines.push("Plan a compatible update for the matched copies above. Verify the active version and conditions, check other advisories, describe rollback and request approval before changing anything. Recheck after restart.".into());
    }
    if affected {
        if view.share {
            lines.push(String::new());
        }
        lines.push("Version and process evidence cannot establish compromise.".into());
    }
    let warnings = stats["issues"].as_array().map_or(0, Vec::len);
    lines.push(format!(
        "{} coverage issues · {} unresolved versions · No software changed.",
        warnings, stats["unresolved"]
    ));
    if day(&report.date) > stamp
        && !matches!(
            report.catalog.refresh.status.as_str(),
            "updated" | "unchanged"
        )
    {
        lines.push("Catalog predates today (UTC). A new warning may be missing.".into())
    }
    let output = lines.join("\n");
    if view.share {
        wrap_share(&output)
    } else {
        output
    }
}

// Keep evidence and suggested updates visible in a narrow recording window.
// Long version numbers and package names can be unbroken tokens.
fn wrap_share(text: &str) -> String {
    const WIDTH: usize = 78;
    let mut output = Vec::new();
    for src in text.lines() {
        let mut rest = src;
        let mut indent = "";
        while rest.chars().count() + indent.len() > WIDTH {
            let max = rest.char_indices().nth(WIDTH - indent.len()).unwrap().0;
            let cut = rest[..max].rfind(' ').filter(|i| *i > 4).unwrap_or(max);
            output.push(format!("{indent}{}", rest[..cut].trim_end()));
            rest = rest[cut..].trim_start_matches([' ', '·']);
            indent = "   ";
        }
        output.push(format!("{indent}{rest}"));
    }
    output.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn long_share_preserves_evidence() {
        let sample = format!(
            "   Active environment, import unverified · affected · Advisory fix 1.0.1 · 4 other issues in that fix · 2 processes · TCP none\n\n{}",
            "a".repeat(200)
        );
        let display = wrap_share(&sample);
        assert!(display.lines().all(|s| s.chars().count() <= 78));
        assert!(display.contains("1.0.1") && display.contains("TCP none"));
        assert!(display.contains("\n\n"));
        assert_eq!(display.matches('a').count(), sample.matches('a').count());
    }
}
