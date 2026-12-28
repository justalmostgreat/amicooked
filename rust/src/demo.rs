//! Synthetic metadata and file identity. All scoring and matching goes through the real scanner.
use crate::{
    catalog::Catalog,
    inventory::Inventory,
    processes::Snapshot,
    scan::{DEMO, Filters, Report, scan},
};
use anyhow::{Context, Result, ensure};
use serde_json::json;
use std::{
    env, fs,
    io::{self, IsTerminal, Write},
};

pub fn sample(db: &Catalog, after: bool) -> Result<Report<'_>> {
    let (version, node) = if after {
        ("1.2.1", "26.15.1")
    } else {
        ("1.2.0", "26.12.0")
    };
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cellar = root.join("Cellar");
    let mut inv = Inventory::new(root.join("empty-home"), "mac", false, 8);
    let pid = std::process::id() + 1;
    let mut snapshot = Snapshot::default();
    snapshot.files_ok = true;
    snapshot.names.insert(pid, "node".into());
    for (path, deps) in [
        (
            cellar.join(format!("node/{node}/bin/node")),
            json!([{"full_name":"brotli","pkg_version":version,"declared_directly":true}]),
        ),
        (
            cellar.join(format!("brotli/{version}/lib/libbrotlidec.{version}.dylib")),
            json!([]),
        ),
    ] {
        let dir = path.parent().unwrap();
        fs::create_dir_all(dir)?;
        fs::write(&path, b"sample metadata fixture")?;
        fs::write(
            dir.parent().unwrap().join("INSTALL_RECEIPT.json"),
            json!({"source":{"tap":"homebrew/core"},"runtime_dependencies":deps}).to_string(),
        )?;
        snapshot
            .mapped
            .entry(path.clone())
            .or_default()
            .insert(pid, crate::processes::identity(&path.metadata()?));
        if path.ends_with("node") {
            snapshot.executables.insert(pid, "node".into());
        }
    }
    inv.cellar(&cellar);
    snapshot.labels.insert(pid, "Playwright MCP");
    snapshot.labels_ok = true;
    snapshot.tcp_ok = true;
    inv.observe(snapshot);
    scan(&inv, db, Some(DEMO), &Filters::default())
}

pub fn run(db: &Catalog, after: bool, walkthrough: bool) -> Result<()> {
    let tty = io::stdout().is_terminal() && env::var("TERM").as_deref() != Ok("dumb");
    let interactive = walkthrough
        && env::var_os("AMIAFFECTED_INTERACTIVE").as_deref() == Some(std::ffi::OsStr::new("1"))
        && io::stdin().is_terminal()
        && io::stdout().is_terminal();
    let styled = |text: &str, code: &str| {
        if tty && env::var_os("NO_COLOR").is_none() {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    };
    for &recheck in if walkthrough {
        &[false, true][..]
    } else if after {
        &[true]
    } else {
        &[false]
    } {
        let report = sample(db, recheck)?;
        ensure!(
            report.status == if recheck { "outside" } else { "affected" },
            "Sample unavailable with this catalog."
        );
        let row = &report.rows[0];
        let e = &row.evidence[0];
        let process = e
            .exposure
            .as_ref()
            .and_then(|x| x.processes.first())
            .filter(|p| p.proof == "library" && p.network == "none");
        let Some(p) = process else {
            anyhow::bail!("Could not verify the sample mapping.")
        };
        if tty && interactive {
            print!("\x1b[2J\x1b[H")
        }
        println!(
            "{}",
            styled("Am I Affected?    /    SAMPLE MAC    /    OFFLINE", "1;36")
        );
        println!(
            "{}\nSimulated install and process. Real advisory data.\n",
            "─".repeat(72)
        );
        if recheck {
            println!("{}", styled(&format!("FIXED IN SAMPLE   {DEMO}"), "1;32"))
        } else {
            println!(
                "{}",
                styled(
                    &format!(
                        "{}   {DEMO}   ·   {}",
                        e.priority.unwrap_or("Review").to_uppercase(),
                        row.pkg.level.to_uppercase()
                    ),
                    "1;31"
                )
            )
        }
        println!(
            "{}",
            styled(
                &format!(
                    "{}  →  Node.js {}  →  Brotli {}",
                    p.tool,
                    p.executable_version.as_deref().unwrap_or("?"),
                    e.version.as_deref().unwrap_or("?")
                ),
                "1"
            )
        );
        println!("Decoder loaded   ·   No listening TCP socket observed");
        if recheck {
            println!(
                "\n{}",
                styled("RECHECK   The helper loaded the patched decoder.", "1;32")
            );
            println!("This result covers one advisory in the sample environment.");
        } else {
            if row.pkg.exploited.is_some() {
                println!(
                    "{}",
                    styled(
                        "CISA has documented exploitation of this vulnerability.",
                        "1;33"
                    )
                )
            }
            println!(
                "\nWhat could happen · If the helper unpacks harmful web data, it could\ncrash or let someone run code with the helper’s permissions.\n"
            );
            println!(
                "{}",
                styled(
                    &format!(
                        "Update Brotli to {} or a later patched release and update Node.js.\nRestart the helper and check again.",
                        e.fix.as_deref().unwrap_or("a fixed version")
                    ),
                    "1;33"
                )
            );
        }
        println!("\nSample only. No software on your computer was checked or changed.");
        if interactive {
            print!(
                "\nPress Return to {}.",
                if recheck {
                    "finish"
                } else {
                    "see the simulated fix"
                }
            );
            io::stdout().flush()?;
            if io::stdin().read_line(&mut String::new())? == 0 {
                break;
            }
        } else if walkthrough && !recheck {
            println!()
        }
    }
    Ok(())
}

/// Run the real scanner twice on a disposable project. Limit the story to one
/// validated warning so a sample never promises that every other risk is gone.
pub fn project(db: &Catalog) -> Result<()> {
    const WARNING: &str = "CVE-2022-31042";
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let file = root.join("composer.json");
    let mut explanation = None;
    for (release, expected) in [("7.4.3", "affected"), ("7.19.2", "outside")] {
        fs::write(
            &file,
            serde_json::to_vec(&json!({"require":{"guzzlehttp/guzzle":release}}))?,
        )?;
        let mut inv = Inventory::new(root.join("fictional"), "folders", false, 0);
        inv.collect(std::slice::from_ref(&root));
        let r = scan(&inv, db, Some(WARNING), &Filters::default())?;
        ensure!(
            r.status == expected
                && r.rows
                    .iter()
                    .any(|row| row.pkg.name == "guzzlehttp/guzzle"
                        && row.pkg.ecosystem == "Packagist"),
            "This catalog does not match the project demo."
        );
        if expected == "affected" {
            explanation = r.rows.iter().find_map(|row| row.worst_case);
        }
    }
    let impact = explanation.context("No impact details for this sample")?;
    println!("Am I Affected?    /    FICTIONAL PHP PROJECT    /    OFFLINE");
    println!("A sample shop lists Guzzle 7.4.3 in composer.json. It matches {WARNING}.");
    println!("What could happen · {impact}");
    println!(
        "We found a version in a file. That alone cannot show the shop used it or anyone broke in."
    );
    println!("In the sample, the owner approves changing just that version to 7.19.2.");
    println!(
        "Recheck · The new declaration is outside the range for this warning. Installed copies and tests still need checking."
    );
    println!("Sample only. No software on your computer was checked or changed.");
    Ok(())
}
