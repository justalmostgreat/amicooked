//! Synthetic metadata and file identity. All scoring and matching goes through the real scanner.
use crate::{
    catalog::Catalog,
    inventory::Inventory,
    processes::Snapshot,
    scan::{DEMO, Filters, Report, scan},
};
use anyhow::{Result, ensure};
use serde_json::json;
use std::{
    env, fs,
    io::{self, IsTerminal, Write},
    os::unix::fs::MetadataExt,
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
    let mut text = format!("p{pid}\0cnode\0\n");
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
        text.push_str(&format!(
            "ftxt\0i{}\0n{}\0\n",
            path.metadata()?.ino(),
            path.display()
        ));
    }
    inv.cellar(&cellar);
    let mut snapshot = Snapshot::default();
    snapshot.fields(text.as_bytes(), false);
    snapshot.labels.insert(pid, "Playwright MCP");
    snapshot.labels_ok = true;
    snapshot.tcp_ok = true;
    inv.observe(snapshot);
    scan(&inv, db, Some(DEMO), &Filters::default())
}

pub fn run(db: &Catalog, after: bool, walkthrough: bool) -> Result<()> {
    let tty = io::stdout().is_terminal() && env::var("TERM").as_deref() != Ok("dumb");
    let interactive = walkthrough && io::stdin().is_terminal() && io::stdout().is_terminal();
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
            styled("am i cooked?    /    SAMPLE MAC    /    OFFLINE", "1;36")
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
                "\nBrotli unpacks compressed web responses. A malicious response could\ncrash this helper or let someone run code with its permissions.\n"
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
        println!("\nSample only. No software on your Mac was checked or changed.");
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
