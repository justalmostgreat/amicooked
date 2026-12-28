//! User-local, reversible setup. No edits to assistant configuration or shell profiles.
use crate::platform;
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use serde_json::json;
use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
};

mod prior;
pub const SKILL: &[u8] = include_bytes!("../../assistant/skills/amiaffected/SKILL.md");
const UI: &[u8] = include_bytes!("../../assistant/skills/amiaffected/agents/openai.yaml");

#[derive(Args)]
pub struct Setup {
    #[arg(long,value_parser=["codex","claude","both"])]
    pub assistant: String,
    /// After the user's permission, install the scanner and copy the named skill
    #[arg(long)]
    pub approve: bool,
    /// Remove this version of the named skill. Keep the scanner if another skill uses it.
    #[arg(long)]
    pub remove: bool,
    /// As part of this approved setup, check exactly one named project
    #[arg(long, requires = "approve", conflicts_with = "remove")]
    pub review: Option<PathBuf>,
    /// Allow replacement only of known, unchanged v0.5.0, v0.5.1 or v0.5.2 files
    #[arg(long, requires = "approve", conflicts_with = "remove")]
    pub upgrade: bool,
}
pub fn installed(home: &Path) -> PathBuf {
    platform::root(home).join("bin").join(if cfg!(windows) {
        "amiaffected.exe"
    } else {
        "amiaffected"
    })
}
fn skill(home: &Path, client: &str) -> PathBuf {
    home.join(if client == "codex" {
        ".agents/skills/amiaffected"
    } else {
        ".claude/skills/amiaffected"
    })
}
fn same(path: &Path, data: &[u8]) -> bool {
    path.is_file()
        && !platform::redirected(path).unwrap_or(true)
        && crate::inventory::read_bytes(path, data.len() as u64).is_ok_and(|bytes| bytes == data)
}
fn install_skill(home: &Path, client: &str, upgrade: bool) -> Result<&'static str> {
    let folder = skill(home, client);
    let parent = folder.parent().unwrap();
    platform::dir(parent)?;
    if folder.exists() || folder.is_symlink() {
        if upgrade && prior::upgrade_skill(&folder, client)? {
            return Ok("updated");
        }
        ensure!(
            !platform::redirected(&folder)?
                && same(&folder.join("SKILL.md"), SKILL)
                && (client != "codex" || same(&folder.join("agents/openai.yaml"), UI)),
            "A different skill already exists"
        );
        return Ok("already installed");
    }
    let staging = tempfile::Builder::new()
        .prefix(".amiaffected-")
        .tempdir_in(parent)?;
    platform::write(&staging.path().join("SKILL.md"), SKILL, false)?;
    if client == "codex" {
        platform::write(&staging.path().join("agents/openai.yaml"), UI, false)?;
    }
    ensure!(!folder.try_exists()?, "A skill appeared during setup");
    fs::rename(staging.path(), &folder)?;
    Ok("installed")
}
fn uninstall_skill(home: &Path, client: &str) -> Result<&'static str> {
    let folder = skill(home, client);
    if !folder.try_exists()? && !folder.is_symlink() {
        return Ok("absent");
    }
    let main = folder.join("SKILL.md");
    let ui = folder.join("agents/openai.yaml");
    ensure!(
        !platform::redirected(&folder)?
            && same(&main, SKILL)
            && (client != "codex" || same(&ui, UI)),
        "The skill has changed. Leave it in place for review."
    );
    if client == "codex" {
        fs::remove_file(ui)?;
        let _ = fs::remove_dir(folder.join("agents"));
    }
    fs::remove_file(main)?;
    let _ = fs::remove_dir(folder);
    Ok("removed")
}
fn copy(home: &Path, source: &Path, upgrade: bool) -> Result<&'static str> {
    let path = installed(home);
    platform::dir(path.parent().unwrap())?;
    let expected = platform::hash_file(source)?;
    let replacing = path.exists() || path.is_symlink();
    if replacing {
        let existing = platform::hash_file(&path)?;
        if existing == expected {
            return Ok("already installed");
        }
        ensure!(
            upgrade && prior::scanner(&existing),
            "Different scanner already installed. No replacement allowed."
        );
        let daily = platform::root(home).join("daily.json");
        ensure!(
            !daily.try_exists()? && !daily.is_symlink(),
            "Stop daily checks before upgrading the scanner."
        );
    }
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    std::io::copy(&mut fs::File::open(source)?, &mut tmp)?;
    tmp.flush()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    tmp.as_file().sync_all()?;
    ensure!(
        platform::hash_file(tmp.path())? == expected,
        "Copy verification failed"
    );
    if replacing {
        ensure!(
            prior::scanner(&platform::hash_file(&path)?),
            "Installed scanner changed during setup"
        );
        tmp.persist(&path)?;
        return Ok("updated");
    }
    tmp.persist_noclobber(path)?;
    Ok("installed")
}
pub fn verify(home: &Path) -> Result<()> {
    let path = installed(home);
    let exe = env::current_exe()?.canonicalize()?;
    ensure!(
        path.is_file() && !platform::redirected(&path)? && path.canonicalize()? == exe,
        "Run the installed scanner after setup for daily checks"
    );
    Ok(())
}
pub fn run(home: &Path, setup: Setup, offline: bool) -> Result<u8> {
    let scanner = installed(home);
    let jobs = ["codex", "claude"]
        .into_iter()
        .filter(|&k| setup.assistant == "both" || k == setup.assistant);
    if !setup.approve {
        println!(
            "Preview only. {} for {} in this account. No project scan, patch, background job or assistant settings edit.",
            if setup.remove {
                "Remove the matching skill and unused scanner"
            } else {
                "Install the scanner, offline warning catalog and skill"
            },
            setup.assistant
        );
        return Ok(0);
    }
    let review = setup
        .review
        .map(|folder| crate::review::project(home, folder, offline))
        .transpose()?;
    let source = env::current_exe()?.canonicalize()?;
    let root = platform::root(home);
    let mut status =
        json!({"personal_scan":false,"schedule_created":false,"project_changes":false});
    let mut partial = false;
    if !setup.remove {
        let seed = platform::seed(home)?;
        crate::catalog::Catalog::open(&seed).context("Catalog verification failed")?;
        status["scanner"] = json!(copy(home, &source, setup.upgrade)?);
    } else if root.join("daily.json").try_exists()? {
        bail!("Disable daily checks before removing setup.");
    }
    for client in jobs {
        let result = if setup.remove {
            uninstall_skill(home, client)
        } else {
            install_skill(home, client, setup.upgrade)
        };
        match result {
            Ok(label) => status[client] = json!(label),
            Err(e) => {
                partial = true;
                let permission = e
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
                status[client] = if permission {
                    json!("blocked by permissions. Keep system protections on.")
                } else {
                    json!("blocked or different files present. Do not overwrite.")
                };
                if !setup.remove {
                    status["fallback"] = json!(
                        "The scanner is installed. Run its guide command for the same assistant instructions, even in a future chat. No shortcut is required."
                    );
                }
            }
        }
    }
    if setup.remove {
        status["scanner"] = json!("retained");
        if !partial
            && !skill(home, "codex").exists()
            && !skill(home, "claude").exists()
            && scanner.exists()
        {
            ensure!(
                !platform::redirected(&scanner)?
                    && platform::hash_file(&scanner)? == platform::hash_file(&source)?,
                "Different scanner left in place"
            );
            if cfg!(windows) && scanner.canonicalize()? == source {
                status["scanner"] =
                    json!("Close this scanner and use the verified release copy to finish removal");
                partial = true;
            } else {
                fs::remove_file(scanner)?;
                status["scanner"] = json!("removed");
            }
        }
        status["data"] = json!(
            "Local warning cache, daily history and any edit backups are retained for review."
        );
    }
    if let Some(runtime) = review {
        // Setup and review are one app call. A blocked shortcut never broadens
        // scope or triggers another permission request.
        status["personal_scan"] = json!(true);
        if crate::review::run(runtime, true, Some(status.clone())).is_err() {
            crate::write_json(
                &json!({"setup":status,"error":"Setup finished. Project check incomplete. No project file was edited."}),
            )?;
            return Ok(2);
        }
    } else {
        crate::write_json(&status)?;
    }
    Ok(if partial { 2 } else { 0 })
}
