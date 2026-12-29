use crate::config::AppConfig;
use crate::drm_output::{Crop, CropMode};
use crate::mitm::protos::{DisplayType, KeyCode, VideoCodecResolutionType, VideoFrameRateType};
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use simplelog::*;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::str::FromStr;

fn default_true() -> bool {
    true
}

fn default_display_type() -> DisplayType {
    DisplayType::DISPLAY_TYPE_AUXILIARY
}

fn default_codec_resolution() -> VideoCodecResolutionType {
    VideoCodecResolutionType::VIDEO_1280x720
}

pub fn video_resolution_dimensions(resolution: VideoCodecResolutionType) -> (i32, i32) {
    match resolution {
        VideoCodecResolutionType::VIDEO_800x480 => (800, 480),
        VideoCodecResolutionType::VIDEO_1280x720 => (1280, 720),
        VideoCodecResolutionType::VIDEO_1920x1080 => (1920, 1080),
        VideoCodecResolutionType::VIDEO_2560x1440 => (2560, 1440),
        VideoCodecResolutionType::VIDEO_3840x2160 => (3840, 2160),
        VideoCodecResolutionType::VIDEO_720x1280 => (720, 1280),
        VideoCodecResolutionType::VIDEO_1080x1920 => (1080, 1920),
        VideoCodecResolutionType::VIDEO_1440x2560 => (1440, 2560),
        VideoCodecResolutionType::VIDEO_2160x3840 => (2160, 3840),
    }
}

fn default_frame_rate() -> VideoFrameRateType {
    VideoFrameRateType::VIDEO_FPS_30
}

fn default_density() -> u32 {
    160
}

fn default_viewing_distance() -> u32 {
    300
}

fn default_touch_width() -> i32 {
    1280
}

fn default_touch_height() -> i32 {
    720
}

fn serialize_display_type<S>(
    value: &DisplayType,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&value.to_string())
}

fn deserialize_display_type<'de, D>(deserializer: D) -> std::result::Result<DisplayType, D::Error>
where
    D: Deserializer<'de>,
{
    let s = String::deserialize(deserializer)?;
    DisplayType::from_str(&s).map_err(serde::de::Error::custom)
}

fn serialize_codec_resolution<S>(
    value: &VideoCodecResolutionType,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&value.to_string())
}

fn deserialize_codec_resolution<'de, D>(
    deserializer: D,
) -> std::result::Result<VideoCodecResolutionType, D::Error>
where
    D: Deserializer<'de>,
{
    let s = String::deserialize(deserializer)?;
    VideoCodecResolutionType::from_str(&s).map_err(serde::de::Error::custom)
}

fn serialize_frame_rate<S>(
    value: &VideoFrameRateType,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&value.to_string())
}

fn deserialize_frame_rate<'de, D>(
    deserializer: D,
) -> std::result::Result<VideoFrameRateType, D::Error>
where
    D: Deserializer<'de>,
{
    let s = String::deserialize(deserializer)?;
    VideoFrameRateType::from_str(&s).map_err(serde::de::Error::custom)
}

fn normalize_keycode_name(value: &str) -> String {
    let normalized = value.trim().to_ascii_uppercase().replace('-', "_");
    match normalized.as_str() {
        "NAVIGATION" => "KEYCODE_NAVIGATION".to_string(),
        "TURN_CARD" | "TURNCARD" => "KEYCODE_TURN_CARD".to_string(),
        _ if normalized.starts_with("KEYCODE_") => normalized,
        _ => format!("KEYCODE_{}", normalized),
    }
}

fn parse_keycode(value: &str) -> Result<KeyCode> {
    let normalized = normalize_keycode_name(value);
    match normalized.as_str() {
        "KEYCODE_NAVIGATION" => Ok(KeyCode::KEYCODE_NAVIGATION),
        "KEYCODE_TURN_CARD" => Ok(KeyCode::KEYCODE_TURN_CARD),
        "KEYCODE_UNKNOWN" => Ok(KeyCode::KEYCODE_UNKNOWN),
        _ => Err(anyhow!(
            "invalid initial_content_keycode '{}': supported values are KEYCODE_NAVIGATION and KEYCODE_TURN_CARD",
            value
        )),
    }
}

fn keycode_name(value: KeyCode) -> &'static str {
    match value {
        KeyCode::KEYCODE_NAVIGATION => "KEYCODE_NAVIGATION",
        KeyCode::KEYCODE_TURN_CARD => "KEYCODE_TURN_CARD",
        KeyCode::KEYCODE_UNKNOWN => "KEYCODE_UNKNOWN",
        _ => "KEYCODE_UNKNOWN",
    }
}

fn serialize_initial_content_keycode<S>(
    value: &Option<KeyCode>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match value {
        Some(value) => serializer.serialize_some(keycode_name(*value)),
        None => serializer.serialize_none(),
    }
}

fn deserialize_initial_content_keycode<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<KeyCode>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(s) = Option::<String>::deserialize(deserializer)? else {
        return Ok(None);
    };
    if s.trim().is_empty() {
        return Ok(None);
    }
    parse_keycode(&s)
        .map(Some)
        .map_err(serde::de::Error::custom)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct InjectDisplaysFile {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub displays: Vec<InjectDisplayProfile>,
    /// Screens connected to this device. If empty, the `hdmi_output_*` options are used.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outputs: Vec<DrmOutputProfile>,
}

impl Default for InjectDisplaysFile {
    fn default() -> Self {
        Self {
            enabled: true,
            displays: Vec::new(),
            outputs: Vec::new(),
        }
    }
}

/// A screen connected to this device which shows one of the Android Auto displays.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DrmOutputProfile {
    /// Stable output name, e.g. hdmi-1 or dsi-1.
    pub id: String,
    pub enabled: bool,
    /// DRM card node, normally /dev/dri/card0.
    pub device: PathBuf,
    /// Explicit connector name, e.g. HDMI-A-1 or DSI-1.
    pub connector: String,
    /// Injected display profile id or main/cluster/aux.
    pub display: String,
    pub rotation: u16,
    pub scaling: bool,
    pub crop_enabled: bool,
    pub crop_mode: String,
    pub crop_x: u32,
    pub crop_y: u32,
    pub crop_w: u32,
    pub crop_h: u32,
    /// Send the touches of this evdev touchscreen to the injected display.
    pub touch_enabled: bool,
    pub touch_device: PathBuf,
    /// Clockwise rotation which turns the touchscreen coordinates into those of the video.
    pub touch_rotation: u16,
}

impl Default for DrmOutputProfile {
    fn default() -> Self {
        Self {
            id: String::new(),
            enabled: false,
            device: PathBuf::from("/dev/dri/card0"),
            connector: String::new(),
            display: String::from("main"),
            rotation: 0,
            scaling: true,
            crop_enabled: false,
            crop_mode: String::from("percent"),
            crop_x: 0,
            crop_y: 0,
            crop_w: 0,
            crop_h: 0,
            touch_enabled: false,
            touch_device: PathBuf::new(),
            touch_rotation: 0,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct InjectDisplayInsets {
    pub top: u32,
    pub bottom: u32,
    pub left: u32,
    pub right: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct InjectDisplayProfile {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(
        default = "default_display_type",
        serialize_with = "serialize_display_type",
        deserialize_with = "deserialize_display_type"
    )]
    pub display_type: DisplayType,
    #[serde(
        default = "default_codec_resolution",
        serialize_with = "serialize_codec_resolution",
        deserialize_with = "deserialize_codec_resolution"
    )]
    pub codec_resolution: VideoCodecResolutionType,
    #[serde(
        default = "default_frame_rate",
        serialize_with = "serialize_frame_rate",
        deserialize_with = "deserialize_frame_rate"
    )]
    pub frame_rate: VideoFrameRateType,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_initial_content_keycode",
        deserialize_with = "deserialize_initial_content_keycode"
    )]
    pub initial_content_keycode: Option<KeyCode>,
    pub width_margin: u32,
    pub height_margin: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_insets: Option<InjectDisplayInsets>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stable_content_insets: Option<InjectDisplayInsets>,
    #[serde(default = "default_density")]
    pub density: u32,
    #[serde(default = "default_viewing_distance")]
    pub viewing_distance: u32,
    #[serde(default = "default_touch_width")]
    pub touch_width: i32,
    #[serde(default = "default_touch_height")]
    pub touch_height: i32,
    /// Whether to advertise a touchscreen inside the input_source_service.
    /// The input_source_service itself can still be advertised when this is false.
    #[serde(default)]
    pub input_touchscreen: bool,
    pub input_source: bool,
}

impl Default for InjectDisplayProfile {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            display_type: default_display_type(),
            codec_resolution: default_codec_resolution(),
            frame_rate: default_frame_rate(),
            initial_content_keycode: None,
            width_margin: 0,
            height_margin: 0,
            content_insets: None,
            stable_content_insets: None,
            density: default_density(),
            viewing_distance: default_viewing_distance(),
            touch_width: default_touch_width(),
            touch_height: default_touch_height(),
            input_touchscreen: false,
            input_source: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct InjectDisplaysResponse {
    pub enabled: bool,
    pub requires_reconnect: bool,
    pub display_id_mode: &'static str,
    pub file: String,
    pub displays: Vec<InjectDisplayProfile>,
    pub outputs: Vec<DrmOutputProfile>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct InjectDisplaysSettingsUpdate {
    pub enabled: Option<bool>,
}

fn display_type_id_prefix(display_type: DisplayType) -> &'static str {
    match display_type {
        DisplayType::DISPLAY_TYPE_MAIN => "main",
        DisplayType::DISPLAY_TYPE_CLUSTER => "cluster",
        DisplayType::DISPLAY_TYPE_AUXILIARY => "auxiliary",
    }
}

fn normalize_id(value: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;

    for ch in value.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }

    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "display".to_string()
    } else {
        trimmed
    }
}

fn generate_display_id(file: &InjectDisplaysFile, display_type: DisplayType) -> String {
    let prefix = display_type_id_prefix(display_type);
    let existing: HashSet<&str> = file.displays.iter().map(|p| p.id.as_str()).collect();

    for index in 1..=9999 {
        let candidate = format!("{}-{}", prefix, index);
        if !existing.contains(candidate.as_str()) {
            return candidate;
        }
    }

    format!("{}-{}", prefix, chrono::Local::now().timestamp())
}

fn validate_profile(profile: &InjectDisplayProfile) -> Result<()> {
    if profile.id.trim().is_empty() {
        return Err(anyhow!("display id must not be empty"));
    }

    match profile.display_type {
        DisplayType::DISPLAY_TYPE_MAIN => {
            return Err(anyhow!("DISPLAY_TYPE_MAIN injection is not supported"));
        }
        DisplayType::DISPLAY_TYPE_CLUSTER => {
            if profile.initial_content_keycode.is_some() {
                return Err(anyhow!(
                    "initial_content_keycode is only supported for DISPLAY_TYPE_AUXILIARY"
                ));
            }
        }
        DisplayType::DISPLAY_TYPE_AUXILIARY => {
            if !profile.input_source {
                return Err(anyhow!(
                    "input_source=true is required for DISPLAY_TYPE_AUXILIARY"
                ));
            }
        }
    }

    if profile.touch_width < 0 || profile.touch_height < 0 {
        return Err(anyhow!("touch dimensions must not be negative"));
    }

    Ok(())
}

fn validate_output(output: &DrmOutputProfile) -> Result<()> {
    if output.id.trim().is_empty() {
        return Err(anyhow!("output id must not be empty"));
    }
    for (name, rotation) in [
        ("rotation", output.rotation),
        ("touch_rotation", output.touch_rotation),
    ] {
        if !matches!(rotation, 0 | 90 | 180 | 270) {
            return Err(anyhow!("{} must be 0, 90, 180 or 270", name));
        }
    }
    if !matches!(output.crop_mode.as_str(), "percent" | "pixel") {
        return Err(anyhow!("crop_mode must be percent or pixel"));
    }
    Ok(())
}

fn validate_file(file: &InjectDisplaysFile) -> Result<()> {
    let mut ids = HashSet::new();
    let mut output_ids = HashSet::new();
    let mut cluster_count = 0usize;

    for profile in &file.displays {
        validate_profile(profile)
            .with_context(|| format!("invalid injected display profile '{}'", profile.id))?;
        if !ids.insert(profile.id.as_str()) {
            return Err(anyhow!("duplicate injected display id: {}", profile.id));
        }
        if profile.display_type == DisplayType::DISPLAY_TYPE_CLUSTER {
            cluster_count += 1;
        }
    }

    for output in &file.outputs {
        validate_output(output).with_context(|| format!("invalid output '{}'", output.id))?;
        if !output_ids.insert(normalize_id(&output.id)) {
            return Err(anyhow!("duplicate output id: {}", output.id));
        }
    }

    if cluster_count > 1 {
        return Err(anyhow!(
            "only one DISPLAY_TYPE_CLUSTER injected display is supported"
        ));
    }

    Ok(())
}

pub fn read_inject_displays_file_sync(path: &Path) -> Result<InjectDisplaysFile> {
    if !path.exists() {
        return Ok(InjectDisplaysFile::default());
    }

    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(InjectDisplaysFile::default());
    }

    let file: InjectDisplaysFile = toml_edit::de::from_str(&raw)
        .with_context(|| format!("failed to parse {}", path.display()))?;
    validate_file(&file)?;
    Ok(file)
}

pub async fn read_inject_displays_file(path: &Path) -> Result<InjectDisplaysFile> {
    if !path.exists() {
        return Ok(InjectDisplaysFile::default());
    }

    let raw = tokio::fs::read_to_string(path)
        .await
        .with_context(|| format!("failed to read {}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(InjectDisplaysFile::default());
    }

    let file: InjectDisplaysFile = toml_edit::de::from_str(&raw)
        .with_context(|| format!("failed to parse {}", path.display()))?;
    validate_file(&file)?;
    Ok(file)
}

pub async fn write_inject_displays_file(path: &Path, file: &InjectDisplaysFile) -> Result<()> {
    validate_file(file)?;

    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }

    let raw = toml_edit::ser::to_string_pretty(file)
        .context("failed to serialize inject display profile file")?;
    tokio::fs::write(path, raw)
        .await
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

pub fn response_for(path: &Path, file: InjectDisplaysFile) -> InjectDisplaysResponse {
    InjectDisplaysResponse {
        enabled: file.enabled,
        requires_reconnect: true,
        display_id_mode: "auto_max_plus_one",
        file: path.display().to_string(),
        displays: file.displays,
        outputs: file.outputs,
    }
}

pub async fn list_displays(path: PathBuf) -> Result<InjectDisplaysResponse> {
    let file = read_inject_displays_file(&path).await?;
    Ok(response_for(&path, file))
}

pub async fn update_settings(
    path: PathBuf,
    update: InjectDisplaysSettingsUpdate,
) -> Result<InjectDisplaysResponse> {
    let mut file = read_inject_displays_file(&path).await?;

    if let Some(enabled) = update.enabled {
        file.enabled = enabled;
    }

    write_inject_displays_file(&path, &file).await?;
    Ok(response_for(&path, file))
}

pub async fn add_display(
    path: PathBuf,
    mut profile: InjectDisplayProfile,
) -> Result<InjectDisplaysResponse> {
    let mut file = read_inject_displays_file(&path).await?;

    if profile.id.trim().is_empty() {
        profile.id = generate_display_id(&file, profile.display_type);
    } else {
        profile.id = normalize_id(&profile.id);
    }
    if profile.name.trim().is_empty() {
        profile.name = profile.id.clone();
    }

    if file.displays.iter().any(|p| p.id == profile.id) {
        return Err(anyhow!(
            "injected display id already exists: {}",
            profile.id
        ));
    }

    file.displays.push(profile);
    write_inject_displays_file(&path, &file).await?;
    Ok(response_for(&path, file))
}

pub async fn upsert_display(
    path: PathBuf,
    id: &str,
    mut profile: InjectDisplayProfile,
) -> Result<InjectDisplaysResponse> {
    let mut file = read_inject_displays_file(&path).await?;
    let id = normalize_id(id);
    profile.id = id.clone();
    if profile.name.trim().is_empty() {
        profile.name = profile.id.clone();
    }

    if let Some(existing) = file.displays.iter_mut().find(|p| p.id == id) {
        *existing = profile;
    } else {
        file.displays.push(profile);
    }

    write_inject_displays_file(&path, &file).await?;
    Ok(response_for(&path, file))
}

pub async fn delete_display(path: PathBuf, id: &str) -> Result<Option<InjectDisplaysResponse>> {
    let mut file = read_inject_displays_file(&path).await?;
    let before = file.displays.len();
    let id = normalize_id(id);
    file.displays.retain(|profile| profile.id != id);

    if file.displays.len() == before {
        return Ok(None);
    }

    write_inject_displays_file(&path, &file).await?;
    Ok(Some(response_for(&path, file)))
}

/// Finds an output by its id, which may be written differently in a manually edited file.
fn output_position(file: &InjectDisplaysFile, id: &str) -> Option<usize> {
    let id = normalize_id(id);
    file.outputs
        .iter()
        .position(|output| normalize_id(&output.id) == id)
}

pub async fn get_output(path: PathBuf, id: &str) -> Result<Option<DrmOutputProfile>> {
    let mut file = read_inject_displays_file(&path).await?;
    Ok(output_position(&file, id).map(|index| file.outputs.swap_remove(index)))
}

pub async fn add_output(
    path: PathBuf,
    mut output: DrmOutputProfile,
) -> Result<InjectDisplaysResponse> {
    let mut file = read_inject_displays_file(&path).await?;

    if output.id.trim().is_empty() {
        output.id = (1..)
            .map(|index| format!("output-{index}"))
            .find(|id| output_position(&file, id).is_none())
            .unwrap_or_default();
    } else {
        output.id = normalize_id(&output.id);
    }
    if output_position(&file, &output.id).is_some() {
        return Err(anyhow!("output id already exists: {}", output.id));
    }

    file.outputs.push(output);
    write_inject_displays_file(&path, &file).await?;
    Ok(response_for(&path, file))
}

/// Replaces or adds the output `id`. It is renamed if `output` has another id.
pub async fn upsert_output(
    path: PathBuf,
    id: &str,
    mut output: DrmOutputProfile,
) -> Result<InjectDisplaysResponse> {
    let mut file = read_inject_displays_file(&path).await?;
    let new_id = if output.id.trim().is_empty() {
        id
    } else {
        &output.id
    };
    output.id = normalize_id(new_id);

    let existing = output_position(&file, id);
    let same_id = output_position(&file, &output.id);
    if same_id.is_some() && same_id != existing {
        return Err(anyhow!("output id already exists: {}", output.id));
    }
    match existing {
        Some(index) => file.outputs[index] = output,
        None => file.outputs.push(output),
    }

    write_inject_displays_file(&path, &file).await?;
    Ok(response_for(&path, file))
}

pub async fn delete_output(path: PathBuf, id: &str) -> Result<Option<InjectDisplaysResponse>> {
    let mut file = read_inject_displays_file(&path).await?;
    let Some(index) = output_position(&file, id) else {
        return Ok(None);
    };
    file.outputs.remove(index);

    write_inject_displays_file(&path, &file).await?;
    Ok(Some(response_for(&path, file)))
}

impl DrmOutputProfile {
    /// The `hdmi_output_*` options as an output.
    fn from_config(cfg: &AppConfig) -> Self {
        Self {
            id: "hdmi".to_string(),
            enabled: cfg.hdmi_output_enabled,
            device: cfg.hdmi_output_device.clone(),
            display: cfg.hdmi_output_display.clone(),
            rotation: cfg.hdmi_output_rotation,
            scaling: cfg.hdmi_output_scaling,
            crop_enabled: cfg.hdmi_output_crop_enabled,
            crop_mode: cfg.hdmi_output_crop_mode.clone(),
            crop_x: cfg.hdmi_output_crop_x,
            crop_y: cfg.hdmi_output_crop_y,
            crop_w: cfg.hdmi_output_crop_w,
            crop_h: cfg.hdmi_output_crop_h,
            ..Self::default()
        }
    }

    /// `margins` are the width and height margins of the shown display.
    pub fn crop(&self, margins: (usize, usize)) -> Option<Crop> {
        self.crop_enabled.then(|| Crop {
            mode: CropMode::parse(&self.crop_mode),
            x: self.crop_x as usize,
            y: self.crop_y as usize,
            w: self.crop_w as usize,
            h: self.crop_h as usize,
            width_margin: margins.0,
            height_margin: margins.1,
        })
    }
}

/// Returns the enabled outputs: the `outputs` of the display injection file, or the one of the
/// `hdmi_output_*` options if there are none.
pub fn drm_outputs(cfg: &AppConfig) -> Vec<DrmOutputProfile> {
    let mut outputs = match read_inject_displays_file_sync(&cfg.inject_displays_file) {
        Ok(file) => file.outputs,
        Err(err) => {
            warn!(
                "DRM/KMS outputs: failed to read {}: {:#}",
                cfg.inject_displays_file.display(),
                err
            );
            Vec::new()
        }
    };
    if outputs.is_empty() {
        outputs.push(DrmOutputProfile::from_config(cfg));
    }
    outputs.retain(|output| output.enabled);
    outputs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn outputs_can_be_edited() {
        let path = std::env::temp_dir().join(format!("aa-proxy-out-{}.toml", uuid::Uuid::new_v4()));
        std::fs::write(&path, "[[outputs]]\nid = \"HDMI_1\"\nenabled = true\n").unwrap();
        let ids = |response: &InjectDisplaysResponse| -> Vec<String> {
            response.outputs.iter().map(|o| o.id.clone()).collect()
        };
        let output = |id: &str, rotation| DrmOutputProfile {
            id: id.to_string(),
            rotation,
            ..DrmOutputProfile::default()
        };

        let added = add_output(path.clone(), output("", 0)).await.unwrap();
        assert_eq!(ids(&added), ["HDMI_1", "output-1"]);
        assert!(add_output(path.clone(), output("hdmi 1", 0)).await.is_err());
        assert!(add_output(path.clone(), output("x", 45)).await.is_err());

        // The manually written id is found and not duplicated
        let saved = upsert_output(path.clone(), "HDMI_1", output("HDMI_1", 90)).await;
        assert_eq!(ids(&saved.unwrap()), ["hdmi-1", "output-1"]);
        let saved = get_output(path.clone(), "hdmi-1").await.unwrap().unwrap();
        assert_eq!(saved.rotation, 90);

        let renamed = upsert_output(path.clone(), "output-1", output("dsi", 0)).await;
        assert_eq!(ids(&renamed.unwrap()), ["hdmi-1", "dsi"]);
        let taken = upsert_output(path.clone(), "dsi", output("hdmi-1", 0)).await;
        assert!(taken.is_err());

        let left = delete_output(path.clone(), "hdmi-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ids(&left), ["dsi"]);
        assert!(delete_output(path.clone(), "x").await.unwrap().is_none());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn drm_outputs_replace_the_hdmi_options() {
        let path =
            std::env::temp_dir().join(format!("aa-proxy-outputs-{}.toml", std::process::id()));
        let mut cfg = AppConfig::default();
        cfg.inject_displays_file = path.clone();
        assert!(drm_outputs(&cfg).is_empty());

        cfg.hdmi_output_enabled = true;
        cfg.hdmi_output_rotation = 90;
        let outputs = drm_outputs(&cfg);
        assert_eq!(outputs.len(), 1);
        assert_eq!((outputs[0].rotation, outputs[0].scaling), (90, true));
        assert_eq!(outputs[0].crop((0, 0)), None);

        std::fs::write(
            &path,
            "[[outputs]]\nid = \"dsi-1\"\nenabled = true\nconnector = \"DSI-1\"\n\
             [[outputs]]\nid = \"off\"\n",
        )
        .unwrap();
        let outputs = drm_outputs(&cfg);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0].connector, "DSI-1");
        assert_eq!((outputs[0].rotation, outputs[0].touch_rotation), (0, 0));
    }
}
