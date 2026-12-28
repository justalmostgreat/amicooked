mod catalog;
mod component;
mod daily;
mod demo;
#[cfg(not(target_os = "macos"))]
mod device;
mod discovery;
mod feed;
mod fix;
mod impact;
mod inventory;
mod mac;
mod mcp;
mod platform;
mod processes;
mod report;
mod review;
mod scan;
mod schedule;
mod setup;
mod update;
mod versions;

use anyhow::{Context, Result, bail, ensure};
use catalog::Catalog;
use chrono::{Duration, Utc};
use clap::{Args, Parser, Subcommand};
use inventory::{Inventory, read_file};
use regex::Regex;
use scan::{Filters, scan};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::BTreeSet,
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::LazyLock,
};

#[derive(Parser)]
#[command(
    name = "amiaffected",
    version,
    about = "Am I Affected?  ·  Checks public warning feeds before matching software locally. Use --offline to skip downloads."
)]
struct Cli {
    #[arg(
        long,
        global = true,
        help = "Pin a local SQLite catalog and skip downloads"
    )]
    catalog: Option<PathBuf>,
    #[command(subcommand)]
    command: Action,
    #[arg(
        long,
        global = true,
        help = "Use local data only. Never contact update feeds."
    )]
    offline: bool,
}
#[derive(Subcommand)]
enum Action {
    /// Preview installation. Add --approve only after the user agrees
    Setup(setup::Setup),
    /// Read the bundled assistant instructions with no files, scan or network
    Guide,
    /// Check the current project once using temporary data. Never install or edit.
    Quick {
        /// Return the visible card and optional, path-free details from the same scan
        #[arg(long)]
        json: bool,
    },
    /// Show one project card and one proposed next step using one catalog refresh
    Review {
        #[arg(long)]
        folder: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Manage explicitly approved, user-local checks
    Daily {
        #[command(subcommand)]
        action: daily::Daily,
    },
    /// Preview, approve or undo one direct project pin with the assistant
    Fix {
        #[command(subcommand)]
        action: fix::Fix,
    },
    /// Match local metadata against the advisory snapshot
    Scan {
        #[command(flatten)]
        location: Location,
        #[command(flatten)]
        output: Output,
        #[arg(long,conflicts_with_all=["share","json"])]
        brief: bool,
        #[arg(long)]
        kev: bool,
        #[arg(long,value_parser=["running","network"])]
        exposure: Option<String>,
        #[arg(long)]
        package: Option<String>,
        #[arg(long,value_parser=["critical","high","medium","low","unknown"])]
        min_severity: Option<String>,
        #[arg(long,value_parser=clap::value_parser!(u16).range(1..=500))]
        since_days: Option<u16>,
        #[arg(long,value_parser=["critical","high","medium","low"])]
        fail_on: Option<String>,
        #[arg(
            long,
            help = "Compatibility option. Rust never prompts to schedule checks."
        )]
        no_prompt: bool,
    },
    /// Check one CVE or GitHub advisory ID
    Check {
        advisory: String,
        #[command(flatten)]
        location: Location,
        #[command(flatten)]
        output: Output,
    },
    /// Draft a remediation plan for one advisory
    Prompt {
        advisory: String,
        #[command(flatten)]
        location: Location,
    },
    /// Inspect configured AI tools
    Agents {
        #[command(flatten)]
        location: Location,
        #[arg(long)]
        json: bool,
    },
    /// Check feeds and show recent warnings without reading local packages
    Latest {
        #[arg(long,default_value_t=12,value_parser=clap::value_parser!(u16).range(1..=500))]
        limit: u16,
        #[arg(long)]
        json: bool,
    },
    /// Serve tools over standard input and output. Pass --offline to disable public checks
    Mcp {
        #[command(flatten)]
        location: Location,
    },
    /// Fictional project or Mac with real advisory data. No personal scan
    Demo {
        #[arg(long, conflicts_with = "walkthrough")]
        after: bool,
        #[arg(long)]
        walkthrough: bool,
        /// Show a fictional PHP project before and after a one-line change
        #[arg(long,conflicts_with_all=["walkthrough","after"])]
        project: bool,
    },
}
#[derive(Args)]
struct Output {
    #[arg(
        long,
        conflicts_with = "share",
        help = "Full local report, including paths"
    )]
    json: bool,
    #[arg(
        long,
        help = "Hide private labels and paths, keep public package names and versions"
    )]
    share: bool,
    #[arg(long,value_parser=clap::value_parser!(u16).range(1..=500))]
    limit: Option<u16>,
}
#[derive(Args)]
struct Location {
    #[arg(long,value_parser=["agents","standard","folders","mac","device"])]
    scope: Option<String>,
    #[arg(long)]
    folder: Vec<PathBuf>,
    #[arg(long,value_parser=clap::value_parser!(u8).range(0..=40))]
    depth: Option<u8>,
}
#[derive(Deserialize)]
struct Saved {
    scope: String,
    folders: Vec<PathBuf>,
    depth: usize,
}
pub struct Runtime {
    home: PathBuf,
    scope: String,
    folders: Vec<PathBuf>,
    depth: usize,
    catalog: Option<PathBuf>,
    offline: bool,
}
fn settings(home: &Path) -> PathBuf {
    platform::root(home)
}
fn catalog_path(home: &Path, explicit: Option<&Path>, sample: bool) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }
    let bundled = platform::seed(home)?;
    let updated = settings(home).join("catalog.sqlite");
    if !sample
        && updated.is_file()
        && !platform::redirected(&updated).unwrap_or(true)
        && settings(home)
            .canonicalize()
            .is_ok_and(|s| s == settings(home))
        && let Ok(stamp) = Catalog::checked_stamp(&updated)
        && let Ok(saved) = chrono::DateTime::parse_from_rfc3339(&stamp)
        && saved <= Utc::now() + Duration::hours(24)
        && let Ok(initial) = Catalog::stamp(&bundled)
        && chrono::DateTime::parse_from_rfc3339(&initial).is_ok_and(|base| saved >= base)
    {
        return Ok(updated);
    }
    Ok(bundled)
}
impl Runtime {
    fn new(
        home: PathBuf,
        catalog: Option<PathBuf>,
        location: Location,
        offline: bool,
    ) -> Result<Self> {
        let prefs = settings(&home).join("scope.json");
        let saved = if location.scope.is_none() && location.folder.is_empty() && prefs.exists() {
            let prefs: Saved = serde_json::from_str(&read_file(&prefs, 100_000)?)
                .context("Invalid saved scope. Supply --scope explicitly.")?;
            ensure!(
                matches!(
                    prefs.scope.as_str(),
                    "standard" | "agents" | "mac" | "device" | "folders"
                ) && prefs.depth <= 40
                    && prefs.folders.iter().all(|p| p.is_absolute()),
                "Invalid scope settings"
            );
            prefs
        } else {
            Saved {
                scope: location.scope.unwrap_or_else(|| {
                    if location.folder.is_empty() {
                        "standard".into()
                    } else {
                        "folders".into()
                    }
                }),
                folders: location.folder,
                depth: 8,
            }
        };
        let mut folders = vec![];
        for path in saved.folders {
            let path = if let Ok(tail) = path.strip_prefix("~") {
                home.join(tail)
            } else {
                path
            };
            let absolute = std::path::absolute(path)?;
            platform::local(&absolute)?;
            ensure!(
                absolute.parent().is_some()
                    && absolute.is_dir()
                    && !platform::redirected(&absolute)?,
                "Choose an available local folder without links"
            );
            let absolute = absolute.canonicalize()?;
            if !folders.contains(&absolute) {
                folders.push(absolute)
            }
        }
        ensure!(
            saved.scope != "folders" || !folders.is_empty(),
            "Choose a project with --folder"
        );
        ensure!(
            saved.scope != "agents" || folders.is_empty(),
            "Agent scope cannot include folders"
        );
        ensure!(
            cfg!(target_os = "macos") || saved.scope != "mac",
            "Mac scope is only available on macOS"
        );
        Ok(Self {
            home,
            scope: if cfg!(target_os = "macos") && saved.scope == "device" {
                "mac".to_owned()
            } else {
                saved.scope
            },
            folders,
            depth: location.depth.map_or(saved.depth, usize::from),
            catalog,
            offline,
        })
    }
    fn inventory(&self) -> Inventory {
        let mut inv = Inventory::new(self.home.clone(), &self.scope, true, self.depth);
        inv.collect(&self.folders);
        inv
    }
    fn database(&self, offline: bool) -> Result<Catalog> {
        update::open(
            &self.home,
            self.catalog.as_deref(),
            self.offline || offline,
            self.scope == "mac",
        )
    }
}

fn extract(input: &str) -> Result<String> {
    static ID: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i-u)CVE-[0-9]{4}-[0-9]{4,12}|GHSA-[23456789cfghjmpqrvwx]{4}(?:-[23456789cfghjmpqrvwx]{4}){2}").unwrap()
    });
    ensure!(input.len() <= 4096, "Use one advisory ID.");
    let adjacent = |c: char| c.is_alphanumeric() || c == '_' || c == '-';
    let mut ids = BTreeSet::new();
    for candidate in ID.find_iter(input) {
        if input[..candidate.start()]
            .chars()
            .next_back()
            .is_some_and(adjacent)
            || input[candidate.end()..]
                .chars()
                .next()
                .is_some_and(adjacent)
        {
            continue;
        }
        let id = candidate.as_str();
        ids.insert(if id[..3].eq_ignore_ascii_case("CVE") {
            id.to_ascii_uppercase()
        } else {
            format!("GHSA-{}", id[5..].to_ascii_lowercase())
        });
    }
    ensure!(ids.len() == 1, "Use one CVE or GitHub advisory ID.");
    Ok(ids.pop_first().unwrap())
}
fn write_json(data: &impl serde::Serialize) -> Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    serde_json::to_writer(&mut out, data)?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}
fn cutoff(days: u16) -> String {
    (Utc::now() - Duration::days(i64::from(days))).to_rfc3339()
}
fn execute(
    runtime: Runtime,
    id: Option<String>,
    output: Output,
    filters: Filters,
    brief: bool,
    prompt: bool,
    fail_on: Option<&str>,
) -> Result<u8> {
    if (brief || filters.exposure.is_some()) && !matches!(runtime.scope.as_str(), "mac" | "device")
    {
        bail!("Choose device scope for live evidence and brief reports.")
    }
    ensure!(
        filters.exposure != Some("network") || runtime.scope == "mac",
        "Network evidence is only supported in Mac device scope"
    );
    let db = runtime.database(false)?;
    let inv = runtime.inventory();
    let result = scan(&inv, &db, id.as_deref(), &filters)?;
    if output.json {
        write_json(&result)?
    } else {
        let limit = if output.share {
            output.limit.unwrap_or(3).min(5)
        } else {
            output.limit.unwrap_or(12)
        };
        let view = report::View {
            limit: limit.into(),
            private: !prompt && !output.share,
            share: output.share,
            prompt,
            brief,
            all: filters.package.is_some() && !output.share,
        };
        if !view.share {
            println!("Am I Affected?    /    LOCAL CHECK");
        }
        println!("{}", report::text(&result, &view));
    }
    if matches!(result.status, "unsupported" | "empty")
        || filters.exposure.is_some()
            && result
                .exposure_summary
                .as_ref()
                .is_none_or(|s| s["visibility"] != "available")
    {
        return Ok(2);
    }
    if fail_on.is_some_and(|level| {
        result.rows.iter().any(|r| {
            r.status == versions::Status::Affected
                && scan::severity(&r.pkg.level) <= scan::severity(level)
        })
    }) {
        return Ok(1);
    }
    Ok(0)
}
fn run(cli: Cli) -> Result<u8> {
    let home = platform::home()?;
    let runtime = |location| Runtime::new(home.clone(), cli.catalog.clone(), location, cli.offline);
    match cli.command {
        Action::Quick { json } => {
            ensure!(
                cli.catalog.is_none(),
                "Quick check uses the verified release data"
            );
            review::quick(&home, cli.offline, json)?;
        }
        Action::Review { folder, json } => {
            ensure!(
                cli.catalog.is_none(),
                "Project cards require verified saved data"
            );
            review::run(review::project(&home, folder, cli.offline)?, json, None)?;
        }
        Action::Fix { action } => {
            ensure!(
                cli.catalog.is_none(),
                "Fixes use only the bundled or validated saved catalog"
            );
            fix::run(&home, action, cli.offline)?;
        }
        Action::Daily { action } => {
            ensure!(
                cli.catalog.is_none(),
                "Daily checks use only the bundled or validated saved catalog"
            );
            daily::run(&home, action, cli.offline)?;
        }
        Action::Setup(args) => {
            ensure!(cli.catalog.is_none(), "Setup must use the embedded catalog");
            return setup::run(&home, args, cli.offline);
        }
        Action::Guide => io::stdout().lock().write_all(setup::SKILL)?,
        Action::Agents { location, json } => {
            let inv = runtime(location)?.inventory();
            if json {
                write_json(&inv.stats())?
            } else {
                println!(
                    "Am I Affected?    /    AGENTS\n{}",
                    report::agents(&inv.stats(), true)
                )
            }
        }
        Action::Demo {
            after,
            walkthrough,
            project,
        } => {
            let db = Catalog::open(&catalog_path(&home, cli.catalog.as_deref(), true)?)?;
            if project {
                demo::project(&db)?;
            } else {
                demo::run(&db, after, walkthrough)?;
            }
        }
        Action::Latest { limit, json } => {
            let db = update::open(&home, cli.catalog.as_deref(), cli.offline, true)?;
            let news = report::news(&db, limit.into())?;
            if json {
                write_json(&news)?
            } else {
                println!(
                    "Am I Affected?    /    LATEST\n{}",
                    report::news_text(&news)
                )
            }
        }
        Action::Check {
            advisory,
            location,
            output,
        } => {
            return execute(
                runtime(location)?,
                Some(extract(&advisory)?),
                output,
                Filters::default(),
                false,
                false,
                None,
            );
        }
        Action::Prompt { advisory, location } => {
            return execute(
                runtime(location)?,
                Some(extract(&advisory)?),
                Output {
                    json: false,
                    share: false,
                    limit: None,
                },
                Filters::default(),
                false,
                true,
                None,
            );
        }
        Action::Scan {
            location,
            output,
            brief,
            kev,
            exposure,
            package,
            min_severity,
            since_days,
            fail_on,
            ..
        } => {
            let filters = Filters {
                installed_only: false,
                kev,
                package: package.as_deref(),
                min_severity: min_severity.as_deref(),
                exposure: exposure.as_deref(),
                since: since_days.map(cutoff),
            };
            return execute(
                runtime(location)?,
                None,
                output,
                filters,
                brief,
                false,
                fail_on.as_deref(),
            );
        }
        Action::Mcp { location } => mcp::serve(&runtime(location)?)?,
    }
    Ok(0)
}
fn main() -> ExitCode {
    // Restore normal Unix pipeline behavior if the consumer exits early.
    // SAFETY: before starting threads, set SIGPIPE to the system default handler.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let cli = Cli::parse();
    let sharing = matches!(
        &cli.command,
        Action::Demo { .. }
            | Action::Review { .. }
            | Action::Scan {
                output: Output { share: true, .. },
                ..
            }
            | Action::Check {
                output: Output { share: true, .. },
                ..
            }
    );
    let json = matches!(
        cli.command,
        Action::Agents { json: true, .. }
            | Action::Review { json: true, .. }
            | Action::Latest { json: true, .. }
            | Action::Check {
                output: Output { json: true, .. },
                ..
            }
            | Action::Scan {
                output: Output { json: true, .. },
                ..
            }
    );
    match run(cli) {
        Ok(n) => ExitCode::from(n),
        Err(err) => {
            if json {
                let _ = write_json(
                    &json!({"error":"Unable to complete the check. Review the scope, advisory ID and local catalog."}),
                );
            } else if sharing {
                eprintln!(
                    "Am I Affected? · Unable to show this view. Check the catalog and settings in private."
                );
            } else {
                eprintln!("Am I Affected? · {err}")
            }
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_id() {
        assert_eq!(
            extract("https://example.invalid/cve-2025-6514?secret=1").unwrap(),
            "CVE-2025-6514"
        );
        assert!(extract("XCVE-2025-6514").is_err());
        assert!(extract("CVE-2025-6514 CVE-2025-6515").is_err());
    }
}
