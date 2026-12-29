//! Keeps the HDMI part of the Raspberry Pi firmware `config.txt` in sync with
//! the `outputs` of the display injection file: HDMI is on when any of them is
//! enabled (the DSI screens need the same driver).
//!
//! That file is the only source of truth. [`sync_hdmi`] is called after every
//! change of the outputs and once at startup, so it does not matter who changed
//! them (web UI, companion app, a restored backup, a factory reset or a text
//! editor). Only the marked block is ever touched, and `config.txt` is written
//! only when its content really changes.

use serde::Serialize;
use simplelog::*;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

// module name for logging engine
const NAME: &str = "<i><bright-black> boot-config: </>";

const CONFIG_TXT: &str = "/uboot/config.txt";
/// Exists when the running kernel has the VC4 display driver, also with HDMI off.
const VC4_DRIVER_DIR: &str = "/sys/bus/platform/drivers/vc4-drm";
const DRM_CLASS_DIR: &str = "/sys/class/drm";

const BLOCK_BEGIN: &str = "# BEGIN aa-proxy hdmi";
const BLOCK_END: &str = "# END aa-proxy hdmi";
/// The overlay reserves 256 MB of CMA by default: too much for the boards with
/// 512 MB of RAM ([pi0]: Zero W, Zero 2 W; [pi3+]: 3A+, but also the 3B+).
const BLOCK_LINES: &[&str] = &[
    BLOCK_BEGIN,
    "# managed by aa-proxy (outputs of Display Injection), do not edit",
    "[all]",
    "dtoverlay=vc4-kms-v3d",
    "[pi0]",
    "dtparam=cma-128",
    "[pi3+]",
    "dtparam=cma-128",
    "[all]",
    "dtoverlay=",
    "max_framebuffers=2",
    "avoid_warnings=2",
    BLOCK_END,
];

static SYNC_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HdmiBootStatus {
    /// The board has a Raspberry Pi `config.txt` and a kernel with the driver.
    pub supported: bool,
    /// HDMI is enabled in `config.txt` (by aa-proxy or by the user).
    pub configured: bool,
    /// HDMI is available in the running system.
    pub active: bool,
    /// `config.txt` was changed after the last boot.
    pub reboot_required: bool,
    /// What the user should know, if anything.
    pub message: Option<String>,
}

fn is_kms_overlay(line: &str) -> bool {
    line.trim()
        .strip_prefix("dtoverlay=")
        .is_some_and(|v| v.starts_with("vc4-kms-v3d") || v.starts_with("vc4-fkms-v3d"))
}

/// Line range (inclusive) of the managed block.
fn find_block(lines: &[&str]) -> Result<Option<(usize, usize)>, String> {
    let position = |marker: &str| -> Vec<usize> {
        (0..lines.len())
            .filter(|&i| lines[i].trim() == marker)
            .collect()
    };
    match (
        position(BLOCK_BEGIN).as_slice(),
        position(BLOCK_END).as_slice(),
    ) {
        ([], []) => Ok(None),
        ([begin], [end]) if begin < end => Ok(Some((*begin, *end))),
        _ => Err(format!(
            "damaged \"{BLOCK_BEGIN}\" block, please fix or remove it by hand"
        )),
    }
}

/// Is HDMI enabled by the given `config.txt`, no matter by whom?
fn hdmi_configured(text: &str) -> bool {
    text.lines().any(is_kms_overlay)
}

/// Returns the new content of `config.txt`, equal to `text` if there is nothing to do.
fn update_config_txt(text: &str, enabled: bool) -> Result<String, String> {
    let eol = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let (before, after) = match find_block(&lines)? {
        Some((begin, end)) => (&lines[..begin], &lines[end + 1..]),
        None => (&lines[..], &[][..]),
    };

    // The user already loads the overlay: loading it twice would be wrong.
    let manual = before.iter().chain(after).any(|l| is_kms_overlay(l));

    let mut out = before.concat();
    let mut push = |line: &str| {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push_str(eol);
        }
        out.push_str(line);
        out.push_str(eol);
    };
    if enabled && !manual {
        BLOCK_LINES.iter().for_each(|line| push(line));
    } else {
        // The block ends in the [all] section: don't let the settings that
        // follow it fall into the section that precedes it.
        let next = after
            .iter()
            .map(|l| l.trim())
            .find(|l| !l.is_empty() && !l.starts_with('#'));
        if next.is_some_and(|l| !l.starts_with('[')) {
            push("[all]");
        }
    }
    out.push_str(&after.concat());
    Ok(out)
}

/// Replaces the file so that a power cut leaves either the old or the new one.
fn replace_file(path: &Path, content: &str) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let result = (|| {
        let mut file = File::create(&tmp)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
        return result;
    }
    match path.parent() {
        Some(dir) => File::open(dir)?.sync_all(),
        None => Ok(()),
    }
}

/// Returns true if the file was changed.
fn sync_file(path: &Path, enabled: bool, driver_present: bool) -> Result<bool, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    // Without the driver the overlay would only take memory away.
    let new = update_config_txt(&text, enabled && driver_present)?;
    if new == text {
        return Ok(false);
    }
    replace_file(path, &new).map_err(|e| e.to_string())?;
    Ok(true)
}

/// Is there an HDMI connector (`card0-HDMI-A-1`) in the running system?
fn hdmi_active(drm_class_dir: &Path) -> bool {
    fs::read_dir(drm_class_dir)
        .map(|dir| {
            dir.flatten()
                .any(|e| e.file_name().to_string_lossy().contains("-HDMI-"))
        })
        .unwrap_or(false)
}

fn build_status(
    enabled: bool,
    driver_present: bool,
    configured: bool,
    active: bool,
    error: Option<String>,
) -> HdmiBootStatus {
    let reboot_required = configured != active;
    let message = if let Some(error) = error {
        Some(format!("Cannot update HDMI in {CONFIG_TXT}: {error}"))
    } else if enabled && !driver_present {
        Some("This system image has no HDMI support, please update it first.".to_string())
    } else if reboot_required {
        Some(format!(
            "Reboot the device to turn the HDMI output {}.",
            if configured { "on" } else { "off" }
        ))
    } else {
        None
    };
    HdmiBootStatus {
        supported: driver_present,
        configured,
        active,
        reboot_required,
        message,
    }
}

/// Makes `config.txt` match the outputs of the display injection file and reports
/// the result. Does nothing on boards without `config.txt`. Blocking: use
/// [`sync_hdmi`] in async code.
pub fn sync_hdmi_blocking(inject_displays_file: &Path) -> HdmiBootStatus {
    let path = Path::new(CONFIG_TXT);
    if !path.exists() {
        return HdmiBootStatus {
            supported: false,
            configured: false,
            active: false,
            reboot_required: false,
            message: None,
        };
    }

    let _guard = SYNC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let driver_present = Path::new(VC4_DRIVER_DIR).exists();
    // Leave HDMI as it is if the outputs are not known.
    let outputs = crate::inject_displays::drm_outputs(inject_displays_file);
    let enabled = outputs.as_ref().is_ok_and(|outputs| !outputs.is_empty());
    let result = match outputs {
        Ok(_) => sync_file(path, enabled, driver_present),
        Err(e) => Err(format!("{e:#}")),
    };
    let changed = matches!(result, Ok(true));
    let configured = fs::read_to_string(path).is_ok_and(|text| hdmi_configured(&text));
    let status = build_status(
        enabled,
        driver_present,
        configured,
        hdmi_active(Path::new(DRM_CLASS_DIR)),
        result.err(),
    );
    if changed {
        info!(
            "{} 🖥️ HDMI <b>{}</> in {}",
            NAME,
            if configured { "enabled" } else { "disabled" },
            CONFIG_TXT
        );
    }
    if let Some(message) = &status.message {
        warn!("{} 🖥️ {}", NAME, message);
    }
    status
}

/// See [`sync_hdmi_blocking`].
pub async fn sync_hdmi(inject_displays_file: PathBuf) -> Option<HdmiBootStatus> {
    match tokio::task::spawn_blocking(move || sync_hdmi_blocking(&inject_displays_file)).await {
        Ok(status) => Some(status),
        Err(e) => {
            error!("{} HDMI update failed: {}", NAME, e);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "[all]\nmax_framebuffers=0\n# dtoverlay=vc4-kms-v3d\n[pi02]\narm_64bit=1\n";

    #[test]
    fn enable_and_disable_restores_the_file() {
        let on = update_config_txt(BASE, true).unwrap();
        assert!(on.starts_with(BASE));
        assert!(hdmi_configured(&on));
        assert_eq!(update_config_txt(&on, true).unwrap(), on);
        assert_eq!(update_config_txt(&on, false).unwrap(), BASE);
        assert!(!hdmi_configured(BASE));
        assert_eq!(update_config_txt(BASE, false).unwrap(), BASE);
    }

    #[test]
    fn keeps_crlf_and_adds_a_missing_newline() {
        let on = update_config_txt("[all]\r\narm_64bit=1", true).unwrap();
        assert!(on.starts_with("[all]\r\narm_64bit=1\r\n# BEGIN"));
        assert_eq!(on.matches('\n').count(), on.matches("\r\n").count());
        assert_eq!(
            update_config_txt(&on, false).unwrap(),
            "[all]\r\narm_64bit=1\r\n"
        );
    }

    #[test]
    fn settings_after_the_block_stay_in_the_all_section() {
        let on = update_config_txt(BASE, true).unwrap() + "gpu_mem=128\n";
        assert_eq!(update_config_txt(&on, true).unwrap(), on);
        assert_eq!(
            update_config_txt(&on, false).unwrap(),
            format!("{BASE}[all]\ngpu_mem=128\n")
        );
        let on = update_config_txt(BASE, true).unwrap() + "\n[all]\ngpu_mem=128\n";
        assert_eq!(
            update_config_txt(&on, false).unwrap(),
            format!("{BASE}\n[all]\ngpu_mem=128\n")
        );
    }

    #[test]
    fn outdated_block_is_replaced_in_place() {
        let old = format!("{BASE}{BLOCK_BEGIN}\nold=1\n{BLOCK_END}\n[all]\nx=1\n");
        let new = update_config_txt(&old, true).unwrap();
        assert!(!new.contains("old=1"));
        assert!(new.ends_with(&format!("{BLOCK_END}\n[all]\nx=1\n")));
    }

    #[test]
    fn overlay_added_by_the_user_is_left_alone() {
        let manual = format!("{BASE}[all]\ndtoverlay=vc4-kms-v3d,cma-256\n");
        assert_eq!(update_config_txt(&manual, true).unwrap(), manual);
        assert_eq!(update_config_txt(&manual, false).unwrap(), manual);
    }

    #[test]
    fn damaged_block_is_not_touched() {
        for text in [
            format!("{BLOCK_BEGIN}\nx=1\n"),
            format!("{BLOCK_END}\n{BLOCK_BEGIN}\n"),
            format!("{BLOCK_BEGIN}\n{BLOCK_BEGIN}\n{BLOCK_END}\n"),
        ] {
            assert!(update_config_txt(&text, true).is_err());
            assert!(update_config_txt(&text, false).is_err());
        }
    }

    #[test]
    fn sync_file_writes_only_changes_and_needs_the_driver() {
        let dir = std::env::temp_dir().join(format!("aap-boot-config-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("config.txt");
        fs::write(&path, BASE).unwrap();

        assert_eq!(sync_file(&path, true, false), Ok(false));
        assert_eq!(sync_file(&path, true, true), Ok(true));
        assert_eq!(sync_file(&path, true, true), Ok(false));
        assert!(hdmi_configured(&fs::read_to_string(&path).unwrap()));
        assert_eq!(sync_file(&path, false, true), Ok(true));
        assert_eq!(fs::read_to_string(&path).unwrap(), BASE);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn status_messages() {
        assert_eq!(build_status(true, true, true, true, None).message, None);
        assert_eq!(build_status(false, true, false, false, None).message, None);
        let on = build_status(true, true, true, false, None);
        assert!(on.reboot_required && on.message.unwrap().contains("output on"));
        let off = build_status(false, true, false, true, None);
        assert!(off.reboot_required && off.message.unwrap().contains("output off"));
        let old_image = build_status(true, false, false, false, None);
        assert!(!old_image.reboot_required && old_image.message.is_some());
    }
}
