//! Private per-user storage. Each release embeds the seed; a downloaded
//! advisory can never choose an executable, a filesystem location or a feed URL.
use anyhow::{Context, Result, ensure};
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
pub fn home() -> Result<PathBuf> {
    let key = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    let path = PathBuf::from(std::env::var_os(key).context("Choose a local user profile")?);
    ensure!(
        path.is_absolute() && path.is_dir() && path.parent().is_some(),
        "Invalid user profile"
    );
    let path = path.canonicalize()?;
    local(&path)?;
    Ok(path)
}
pub fn local(path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute()
            && !path
                .components()
                .any(|p| p == std::path::Component::ParentDir),
        "Use an absolute local path without parent traversal"
    );
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        ensure!(
            matches!(path.components().next(),Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)|Prefix::VerbatimDisk(_))),
            "Choose a local drive"
        );
        for c in path.components() {
            if let Component::Normal(value) = c {
                ensure!(!value.to_string_lossy().contains(':'), "Invalid path");
            }
        }
    }
    Ok(())
}
pub fn redirected(path: &Path) -> io::Result<bool> {
    #[cfg(unix)]
    {
        Ok(path.canonicalize()? != path)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if local(path).is_err() {
            return Ok(true);
        }
        let mut current = PathBuf::new();
        for part in path.components() {
            current.push(part);
            if matches!(part, std::path::Component::Normal(_))
                && current.symlink_metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
pub fn root(home: &Path) -> PathBuf {
    if cfg!(windows) {
        home.join(r"AppData\Local\AmIAffected")
    } else if cfg!(target_os = "macos") {
        home.join("Library/Application Support/AmIAffected")
    } else {
        home.join(".local/share/amiaffected")
    }
}
pub fn dir(p: &Path) -> Result<()> {
    local(p)?;
    if p.try_exists()? {
        ensure!(
            p.is_dir() && !redirected(p)?,
            "Refusing a linked or invalid folder"
        );
    } else {
        let parent = p.parent().context("Choose a user folder")?;
        if !parent.exists() {
            dir(parent)?;
        }
        ensure!(!redirected(parent)?, "Refusing a linked parent");
        let d = fs::DirBuilder::new();
        #[cfg(unix)]
        let d = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = d;
            builder.mode(0o700);
            builder
        };
        match d.create(p) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                ensure!(
                    p.is_dir() && !redirected(p)?,
                    "Folder changed during creation"
                );
            }
            other => other?,
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let info = fs::symlink_metadata(p)?;
        // SAFETY: getuid does not take any pointers or mutate process state.
        ensure!(
            info.uid() == unsafe { libc::getuid() } && info.mode() & 0o022 == 0,
            "A private folder is required"
        );
    }
    Ok(())
}
pub fn sha(raw: &[u8]) -> String {
    format!("{:x}", Sha256::digest(raw))
}
pub fn hash_file(path: &Path) -> Result<String> {
    ensure!(!redirected(path)? && path.is_file(), "Invalid file");
    let mut hasher = Sha256::new();
    io::copy(&mut fs::File::open(path)?, &mut hasher)?;
    Ok(format!("{:x}", hasher.finalize()))
}
pub fn write(path: &Path, data: &[u8], replace: bool) -> Result<()> {
    let parent = path.parent().context("Missing parent")?;
    dir(parent)?;
    ensure!(
        !path.is_symlink() && (!path.try_exists()? || (path.is_file() && !redirected(path)?)),
        "Invalid target file"
    );
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    if replace {
        tmp.persist(path)?;
    } else {
        tmp.persist_noclobber(path)?;
    }
    Ok(())
}
pub fn seed(home: &Path) -> Result<PathBuf> {
    const RAW: &[u8] = include_bytes!("../../data/catalog.sqlite.gz");
    let digest = include_str!("../../data/SHA256SUMS")
        .split_whitespace()
        .next()
        .unwrap();
    let folder = root(home);
    dir(&folder)?;
    let out = folder.join(format!("base-{}.sqlite", &digest[..16]));
    if out.is_file() && !redirected(&out)? && hash_file(&out)? == digest {
        return Ok(out);
    }
    ensure!(
        !out.is_symlink() && (!out.try_exists()? || !redirected(&out)?),
        "Invalid local catalog"
    );
    let mut temp = NamedTempFile::new_in(&folder)?;
    io::copy(&mut GzDecoder::new(RAW).take(256_000_000), &mut temp)?;
    temp.as_file().sync_all()?;
    ensure!(
        hash_file(temp.path())? == digest,
        "The embedded warning list failed verification"
    );
    temp.persist(&out)?;
    Ok(out)
}
