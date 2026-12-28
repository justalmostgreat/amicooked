//! Explicitly opted-in, per-user scheduling only. The only task is the installed
//! scanner with fixed arguments. No project path or advisory can enter a command.
use crate::{platform, setup};
#[cfg(unix)]
use anyhow::Context;
#[cfg(unix)]
use anyhow::bail;
use anyhow::{Result, ensure};
#[cfg(unix)]
use std::fs;
use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
use wait_timeout::ChildExt;

pub const ALERT: &str =
    "New package warnings need review. Ask your coding assistant to review Am I Affected.";
pub const INCOMPLETE: &str =
    "A daily check could not finish or its data is incomplete. Review Am I Affected in chat.";
pub trait Scheduler {
    fn install(&self, home: &Path) -> Result<()>;
    fn uninstall(&self, home: &Path) -> Result<()>;
    fn active(&self, home: &Path) -> bool;
    fn notify(&self, alert: &str) -> bool;
}
pub struct Native;
fn run(cmd: &mut Command) -> bool {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let Ok(mut proc) = cmd.spawn() else {
        return false;
    };
    match proc.wait_timeout(Duration::from_secs(20)) {
        Ok(Some(status)) => status.success(),
        _ => {
            let _ = proc.kill();
            let _ = proc.wait();
            false
        }
    }
}
#[cfg(any(target_os = "macos", all(test, unix)))]
fn plist(exe: &Path) -> Result<String> {
    let raw = exe.to_str().context("Use a local Unicode path")?;
    ensure!(
        exe.is_absolute() && !raw.chars().any(char::is_control),
        "Invalid install path"
    );
    let safe = raw
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>com.justalmostgreat.amiaffected.daily</string>
<key>ProgramArguments</key><array><string>{safe}</string><string>daily</string><string>run</string></array>
<key>StartCalendarInterval</key><dict><key>Hour</key><integer>9</integer><key>Minute</key><integer>0</integer></dict>
<key>ProcessType</key><string>Background</string>
</dict></plist>
"#
    ))
}
#[cfg(any(target_os = "linux", all(test, unix)))]
fn units(exe: &Path) -> Result<(String, String)> {
    let raw = exe.to_str().context("Use a local Unicode path")?;
    ensure!(
        exe.is_absolute() && !raw.chars().any(char::is_control),
        "Invalid install path"
    );
    let escaped = raw
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
        .replace('$', "$$");
    Ok((format!("[Unit]\nDescription=Am I Affected local package check\n[Service]\nType=oneshot\nUMask=0077\nExecStart=\"{escaped}\" daily run\n"),
        "[Unit]\nDescription=Am I Affected daily check\n[Timer]\nOnCalendar=*-*-* 09:00:00\nPersistent=true\n[Install]\nWantedBy=timers.target\n".into()))
}
#[cfg(unix)]
fn files(home: &Path) -> Result<Vec<(PathBuf, String)>> {
    let exe = setup::installed(home);
    #[cfg(target_os = "macos")]
    {
        Ok(vec![(
            home.join("Library/LaunchAgents/com.justalmostgreat.amiaffected.daily.plist"),
            plist(&exe)?,
        )])
    }
    #[cfg(target_os = "linux")]
    {
        let root = home.join(".config/systemd/user");
        let (service, timer) = units(&exe)?;
        Ok(vec![
            (root.join("amiaffected-daily.service"), service),
            (root.join("amiaffected-daily.timer"), timer),
        ])
    }
}
#[cfg(unix)]
fn unchanged(path: &Path, data: &str) -> bool {
    !platform::redirected(path).unwrap_or(true)
        && crate::inventory::read_file(path, 32_000).is_ok_and(|raw| raw == data)
}
#[cfg(target_os = "macos")]
fn control(home: &Path, what: &str) -> bool {
    // SAFETY: getuid takes no arguments. Target only the signed-in account's GUI domain.
    let domain = format!("gui/{}", unsafe { libc::getuid() });
    let mut cmd = Command::new("/bin/launchctl");
    let service = format!("{domain}/com.justalmostgreat.amiaffected.daily");
    match what {
        "install" => {
            cmd.arg("bootstrap")
                .arg(domain)
                .arg(home.join("Library/LaunchAgents/com.justalmostgreat.amiaffected.daily.plist"));
        }
        "active" => {
            cmd.arg("print").arg(service);
        }
        "remove" => {
            cmd.arg("bootout").arg(service);
        }
        _ => return false,
    }
    run(&mut cmd)
}
#[cfg(target_os = "linux")]
fn control(_home: &Path, what: &str) -> bool {
    let ctl = |args: &[&str]| run(Command::new("/usr/bin/systemctl").arg("--user").args(args));
    match what {
        "install" => {
            ctl(&["daemon-reload"]) && ctl(&["enable", "--now", "amiaffected-daily.timer"])
        }
        "active" => {
            ctl(&["is-enabled", "amiaffected-daily.timer"])
                && ctl(&["is-active", "amiaffected-daily.timer"])
        }
        "remove" => ctl(&["disable", "--now", "amiaffected-daily.timer"]),
        _ => false,
    }
}
#[cfg(unix)]
impl Scheduler for Native {
    fn install(&self, home: &Path) -> Result<()> {
        let rows = files(home)?;
        ensure!(
            !control(home, "active"),
            "A schedule with this name already exists"
        );
        for (path, _) in &rows {
            ensure!(
                path.symlink_metadata().is_err() && !path.try_exists()?,
                "A job file already exists. Leave it alone."
            );
        }
        let mut created = vec![];
        let result = (|| -> Result<()> {
            for (path, data) in &rows {
                platform::write(path, data.as_bytes(), false)?;
                created.push((path, data));
            }
            ensure!(
                control(home, "install"),
                "Your session could not start the daily job. Use a one-time check."
            );
            if !self.active(home) {
                let _ = control(home, "remove");
                bail!("Could not confirm a working schedule");
            }
            Ok(())
        })();
        if result.is_err() {
            for (p, v) in created {
                if unchanged(p, v) {
                    let _ = fs::remove_file(p);
                }
            }
        }
        result
    }
    fn uninstall(&self, home: &Path) -> Result<()> {
        let rows = files(home)?;
        for (p, s) in &rows {
            ensure!(
                !p.is_symlink() && (!p.try_exists()? || unchanged(p, s)),
                "A scheduler file changed. Daily scans are paused. Review job ownership."
            );
        }
        if control(home, "active") {
            ensure!(
                rows.iter()
                    .all(|(path, contents)| unchanged(path, contents))
                    && control(home, "remove"),
                "Daily checks paused. Could not unload the scheduler."
            );
        } else if cfg!(target_os = "linux")
            && rows
                .iter()
                .all(|(path, contents)| unchanged(path, contents))
        {
            ensure!(
                control(home, "remove"),
                "Daily checks paused. Could not disable the user timer."
            );
        }
        for (p, s) in &rows {
            if unchanged(p, s) {
                fs::remove_file(p)?;
            }
        }
        #[cfg(target_os = "linux")]
        let _ = run(Command::new("/usr/bin/systemctl").args(["--user", "daemon-reload"]));
        Ok(())
    }
    fn active(&self, home: &Path) -> bool {
        files(home).is_ok_and(|rows| rows.iter().all(|(p, v)| unchanged(p, v)))
            && control(home, "active")
    }
    fn notify(&self, alert: &str) -> bool {
        if !matches!(alert, ALERT | INCOMPLETE) {
            return false;
        }
        #[cfg(target_os = "macos")]
        {
            run(Command::new("/usr/bin/osascript").arg("-e").arg(format!(
                "display notification \"{alert}\" with title \"Am I Affected?\""
            )))
        }
        #[cfg(target_os = "linux")]
        {
            run(Command::new("/usr/bin/notify-send").args([
                "--app-name=Am I Affected?",
                "Am I Affected?",
                alert,
            ]))
        }
    }
}
#[cfg(windows)]
fn powershell() -> Option<Command> {
    use std::os::windows::{ffi::OsStringExt, process::CommandExt};
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut b = [0u16; 32768];
    // SAFETY: the buffer holds exactly b.len() writable UTF-16 units.
    let n = unsafe { GetSystemDirectoryW(b.as_mut_ptr(), b.len() as u32) } as usize;
    if n == 0 || n >= b.len() {
        return None;
    }
    let system = PathBuf::from(std::ffi::OsString::from_wide(&b[..n]));
    let mut command = Command::new(system.join(r"WindowsPowerShell\v1.0\powershell.exe"));
    command
        .creation_flags(0x08000000)
        .current_dir(&system)
        .env(
            "PSModulePath",
            system.join(r"WindowsPowerShell\v1.0\Modules"),
        )
        .args(["-NoProfile", "-NonInteractive", "-Command"]);
    Some(command)
}
#[cfg(any(windows, test))]
const TASK: &str = include_str!("schedule.ps1");
#[cfg(windows)]
fn task(home: &Path, op: &str) -> bool {
    let Some(mut cmd) = powershell() else {
        return false;
    };
    let binary = setup::installed(home);
    let Some(raw) = binary.to_str() else {
        return false;
    };
    let path = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    if path.contains(['%', '"']) || path.chars().any(char::is_control) {
        return false;
    }
    run(cmd
        .env("AIA_PROGRAM", path)
        .env(
            "AIA_NAME",
            format!(
                "AmIAffected-Daily-{}",
                &platform::sha(path.as_bytes())[..16]
            ),
        )
        .env("AIA_OPERATION", op)
        .arg(TASK))
}
#[cfg(windows)]
impl Scheduler for Native {
    fn install(&self, home: &Path) -> Result<()> {
        ensure!(
            task(home, "install"),
            "Windows did not confirm a per-user task. Use a one-time check."
        );
        Ok(())
    }
    fn uninstall(&self, home: &Path) -> Result<()> {
        ensure!(
            task(home, "remove"),
            "Daily checks paused. Review the Windows task."
        );
        Ok(())
    }
    fn active(&self, home: &Path) -> bool {
        task(home, "active")
    }
    fn notify(&self, alert: &str) -> bool {
        if !matches!(alert, ALERT | INCOMPLETE) {
            return false;
        }
        let Some(mut cmd) = powershell() else {
            return false;
        };
        run(cmd.env("AIA_ALERT", alert).arg(
            r#"$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$n = New-Object System.Windows.Forms.NotifyIcon
try {
 $n.Icon=[System.Drawing.SystemIcons]::Information
 $n.Visible=$true
 $n.ShowBalloonTip(9000,'Am I Affected?',$env:AIA_ALERT,[System.Windows.Forms.ToolTipIcon]::Info)
 Start-Sleep -Seconds 10
} finally { $n.Dispose() }"#,
        ))
    }
}
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn literal_paths() {
        let path = Path::new("/home/Some User & <x>/$h%H/amiaffected");
        let xml = plist(path).unwrap();
        assert!(xml.contains("&amp; &lt;x&gt;") && !xml.contains("<x>"));
        let (unit, timer) = units(path).unwrap();
        assert!(
            unit.contains("$$h%%H") && unit.contains(" daily run") && timer.contains("09:00:00")
        );
        assert!(units(Path::new("/home/a\nExecStart=no")).is_err());
        assert!(plist(Path::new("/home/a\nx")).is_err());
        assert!(
            TASK.contains("-RunLevel Limited")
                && !TASK.contains("Bypass")
                && !TASK.contains("Invoke-Expression")
        );
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn apple_plist_parser_accepts_the_real_job() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let home = temp.path().canonicalize()?.join("Test account & spaces");
        let files = files(&home)?;
        let (path, xml) = &files[0];
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(path, xml)?;
        assert!(run(Command::new("/usr/bin/plutil")
            .args(["-lint", "--"])
            .arg(path)));
        assert!(
            xml.contains("<string>daily</string><string>run</string>")
                && xml.contains("<integer>9</integer>")
        );
        Ok(())
    }
}
