use super::spec::Image;
use crate::imported_site::backup::tree::Space;
use std::{
    fs::{File, OpenOptions},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::{Command, Stdio},
};

pub(super) fn docker(args: &[&str]) -> Command {
    let mut cmd = Command::new("/usr/bin/timeout");
    cmd.args(["-k", "10", "1800"])
        .arg(crate::docker_sock::resolve_docker_cli())
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

pub(super) fn output(cmd: &mut Command, what: &str) -> Result<String, String> {
    let value = cmd.output().map_err(|_| what)?;
    if !value.status.success() || value.stdout.len() > 256 * 1024 {
        return Err(what.into());
    }
    Ok(String::from_utf8(value.stdout)
        .map_err(|_| what)?
        .trim()
        .to_owned())
}

pub(super) fn capture(
    container: &str,
    file: &Path,
    space: &mut Space,
    bundle: bool,
) -> Result<Image, String> {
    let info = "Không xác minh được image của container nguồn.";
    let id = output(
        &mut docker(&[
            "inspect",
            "--type",
            "container",
            "--format",
            "{{.Image}}",
            container,
        ]),
        info,
    )?;
    let digests = output(
        &mut docker(&["image", "inspect", "--format", "{{json .RepoDigests}}", &id]),
        info,
    )?;
    let registry_digest = serde_json::from_str::<Option<Vec<String>>>(&digests)
        .map_err(|_| info)?
        .unwrap_or_default()
        .into_iter()
        .next();
    let bytes = output(
        &mut docker(&["image", "inspect", "--format", "{{.Size}}", &id]),
        info,
    )?
    .parse()
    .map_err(|_| info)?;
    let image = Image {
        id,
        bytes,
        registry_digest,
    };
    if !image.valid() {
        return Err(info.into());
    }
    // Docker exports by content ID rather than tag, so loading a local-only app image
    // on the replacement cannot retag a different site. A registry reference alone is
    // sufficient only when the administrator opts out of an offline-capable snapshot.
    if bundle || image.registry_digest.is_none() {
        let msg = "Không lưu được image cục bộ để phục hồi trên máy mới.";
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(file)
            .map_err(|_| msg)?;
        let mut child = docker(&["image", "save", &image.id])
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| msg)?;
        let stream = space.stream(&mut child.stdout.take().expect("piped"), &mut out);
        if stream.is_err() {
            let _ = child.kill();
        }
        if !child.wait().map_err(|_| msg)?.success() || !stream.is_ok_and(|n| n > 0) {
            return Err(msg.into());
        }
        out.sync_all().map_err(|_| msg)?;
    }
    Ok(image)
}

pub(super) fn ensure(image: &Image, archive: &Path) -> Result<(), String> {
    let message = "Image phục hồi không có đúng ID hoặc kiến trúc trên máy đích.";
    if !image.valid() {
        return Err(message.into());
    }
    let present = || {
        output(
            &mut docker(&["image", "inspect", "--format", "{{.Id}}", &image.id]),
            message,
        )
        .ok()
        .as_deref()
            == Some(&image.id)
    };
    if present() {
        return Ok(());
    }
    let mut cmd = if archive.try_exists().map_err(|_| message)? {
        // Both Docker's classic save format and its OCI layout have a manifest.json.
        // Reject archive tag aliases before assigning anything to the target daemon.
        let check = Command::new("/usr/bin/python3")
            .args(["-I", "-c", include_str!("verify-image.py")])
            .arg(archive)
            .arg(&image.id)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !check.is_ok_and(|s| s.success()) {
            return Err("Image archive metadata does not match its recorded content ID.".into());
        }
        let mut c = docker(&["image", "load"]);
        c.stdin(File::open(archive).map_err(|_| message)?);
        c
    } else {
        let digest = image.registry_digest.as_deref().ok_or(message)?;
        docker(&["image", "pull", digest])
    };
    if !cmd
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
        || !present()
    {
        return Err(message.into());
    }
    Ok(())
}
