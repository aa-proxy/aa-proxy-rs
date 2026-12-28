//! Direct DRM/KMS output for decoded Android Auto video frames.
//!
//! This is intentionally a small legacy-KMS path: each output uses one connected connector,
//! one CRTC and two dumb XRGB8888 framebuffers. It needs no X11/Wayland and the devices are open
//! only during a session with an output enabled.

use rusty_h264::YuvFrame;
use simplelog::*;
use std::fs::{File, OpenOptions};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

// module name for logging engine
const NAME: &str = "<i><bright-black> drm-output: </>";

/// A page flip completes at the next vertical blank, so a missing event means a lost flip.
const FLIP_TIMEOUT_MS: libc::c_int = 500;

/// Tells the events of different flips apart, also between the outputs sharing a card.
static FLIP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

const DRM_MODE_CONNECTED: u32 = 1;
const DRM_MODE_TYPE_PREFERRED: u32 = 1 << 3;
const DRM_IOCTL_MODE_GETRESOURCES: libc::c_ulong = 0xc04064a0;
const DRM_IOCTL_MODE_SETCRTC: libc::c_ulong = 0xc06864a2;
const DRM_IOCTL_MODE_GETENCODER: libc::c_ulong = 0xc01464a6;
const DRM_IOCTL_MODE_GETCONNECTOR: libc::c_ulong = 0xc05064a7;
const DRM_IOCTL_MODE_GETCRTC: libc::c_ulong = 0xc06864a1;
const DRM_IOCTL_MODE_ADDFB: libc::c_ulong = 0xc01c64ae;
const DRM_IOCTL_MODE_RMFB: libc::c_ulong = 0xc00464af;
const DRM_IOCTL_MODE_CREATE_DUMB: libc::c_ulong = 0xc02064b2;
const DRM_IOCTL_MODE_MAP_DUMB: libc::c_ulong = 0xc01064b3;
const DRM_IOCTL_MODE_DESTROY_DUMB: libc::c_ulong = 0xc00464b4;
const DRM_IOCTL_MODE_PAGE_FLIP: libc::c_ulong = 0xc01864b0;
const DRM_MODE_PAGE_FLIP_EVENT: u32 = 1;

#[repr(C)]
#[derive(Default)]
struct CardResources {
    fb_id_ptr: u64,
    crtc_id_ptr: u64,
    connector_id_ptr: u64,
    encoder_id_ptr: u64,
    count_fbs: u32,
    count_crtcs: u32,
    count_connectors: u32,
    count_encoders: u32,
    min_width: u32,
    max_width: u32,
    min_height: u32,
    max_height: u32,
}

#[repr(C)]
#[derive(Default)]
struct Connector {
    encoders_ptr: u64,
    modes_ptr: u64,
    props_ptr: u64,
    prop_values_ptr: u64,
    count_modes: u32,
    count_props: u32,
    count_encoders: u32,
    encoder_id: u32,
    connector_id: u32,
    connector_type: u32,
    connector_type_id: u32,
    connection: u32,
    mm_width: u32,
    mm_height: u32,
    subpixel: u32,
}

#[repr(C)]
#[derive(Default)]
struct Encoder {
    encoder_id: u32,
    encoder_type: u32,
    crtc_id: u32,
    possible_crtcs: u32,
    possible_clones: u32,
}

#[repr(C)]
#[derive(Default, Copy, Clone, Debug)]
struct ModeInfo {
    clock: u32,
    hdisplay: u16,
    hsync_start: u16,
    hsync_end: u16,
    htotal: u16,
    hskew: u16,
    vdisplay: u16,
    vsync_start: u16,
    vsync_end: u16,
    vtotal: u16,
    vscan: u16,
    vrefresh: u32,
    flags: u32,
    type_: u32,
    name: [u8; 32],
}

#[repr(C)]
#[derive(Default)]
struct SetCrtc {
    connectors_ptr: u64,
    count_connectors: u32,
    crtc_id: u32,
    buffer_id: u32,
    x: u32,
    y: u32,
    gamma_size: u32,
    mode_valid: u32,
    mode: ModeInfo,
}

#[derive(Debug)]
struct SavedCrtc {
    crtc_id: u32,
    buffer_id: u32,
    x: u32,
    y: u32,
    mode_valid: u32,
    mode: ModeInfo,
    connectors: Vec<u32>,
}

#[repr(C)]
#[derive(Default)]
struct AddFb {
    fb_id: u32,
    width: u32,
    height: u32,
    pitch: u32,
    bpp: u32,
    depth: u32,
    handle: u32,
}

#[repr(C)]
#[derive(Default)]
struct DumbBuffer {
    height: u32,
    width: u32,
    bpp: u32,
    flags: u32,
    handle: u32,
    pitch: u32,
    size: u64,
}

#[repr(C)]
#[derive(Default)]
struct MapDumb {
    handle: u32,
    pad: u32,
    offset: u64,
}

#[repr(C)]
#[derive(Default)]
struct PageFlip {
    crtc_id: u32,
    fb_id: u32,
    flags: u32,
    reserved: u32,
    user_data: u64,
}

#[derive(Debug)]
struct ScanoutBuffer {
    map: *mut u8,
    map_len: usize,
    fb_id: u32,
    handle: u32,
    pitch: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CropMode {
    #[default]
    Percent,
    Pixel,
}

impl CropMode {
    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "pixel" | "pixels" | "px" => Self::Pixel,
            _ => Self::Percent,
        }
    }
}

/// A rectangle of the decoded frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub left: usize,
    pub top: usize,
    pub width: usize,
    pub height: usize,
}

impl Rect {
    fn full(width: usize, height: usize) -> Self {
        Self {
            left: 0,
            top: 0,
            width: width.max(1),
            height: height.max(1),
        }
    }
}

/// Selects the part of the decoded frame to show. With `x`, `y`, `w` and `h` all zero the
/// protocol margins are removed and the rest is center-cropped to the aspect ratio of the output.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Crop {
    pub mode: CropMode,
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
    pub width_margin: usize,
    pub height_margin: usize,
}

/// Returns the part of a `src` sized frame which an output of the size `dst` shows.
pub fn source_rect(
    crop: Option<&Crop>,
    src: (usize, usize),
    dst: (usize, usize),
    rotation: u16,
) -> Rect {
    match crop {
        Some(crop) => crop.rect(src, dst, rotation),
        None => Rect::full(src.0, src.1),
    }
}

impl Crop {
    fn rect(&self, src: (usize, usize), dst: (usize, usize), rotation: u16) -> Rect {
        let explicit = self.x > 0 || self.y > 0 || self.w > 0 || self.h > 0;
        match self.mode {
            CropMode::Percent if explicit => self.percent_rect(src),
            CropMode::Pixel if explicit => self.pixel_rect(src),
            _ => self.auto_rect(src, dst, rotation),
        }
    }

    fn auto_rect(
        &self,
        (src_w, src_h): (usize, usize),
        (dst_w, dst_h): (usize, usize),
        rotation: u16,
    ) -> Rect {
        let width_margin = self.width_margin.min(src_w.saturating_sub(1));
        let height_margin = self.height_margin.min(src_h.saturating_sub(1));
        let width = (src_w - width_margin).max(1);
        let height = (src_h - height_margin).max(1);
        // Compare in the orientation of the source.
        let (dst_w, dst_h) = if matches!(rotation, 90 | 270) {
            (dst_h, dst_w)
        } else {
            (dst_w, dst_h)
        };
        let (mut wanted_w, mut wanted_h) = (width, height);
        if dst_w != 0 && dst_h != 0 {
            if width * dst_h > height * dst_w {
                wanted_w = (height * dst_w / dst_h).max(1);
            } else {
                wanted_h = (width * dst_h / dst_w).max(1);
            }
        }
        Rect {
            left: width_margin / 2 + (width - wanted_w) / 2,
            top: height_margin / 2 + (height - wanted_h) / 2,
            width: wanted_w,
            height: wanted_h,
        }
    }

    fn percent_rect(&self, (src_w, src_h): (usize, usize)) -> Rect {
        let size = |src: usize, percent: usize| match percent {
            0 => src.max(1),
            percent => (src * percent.min(100) / 100).max(1),
        };
        let width = size(src_w, self.w);
        let height = size(src_h, self.h);
        Rect {
            left: (src_w * self.x.min(100) / 100).min(src_w.saturating_sub(width)),
            top: (src_h * self.y.min(100) / 100).min(src_h.saturating_sub(height)),
            width,
            height,
        }
    }

    fn pixel_rect(&self, (src_w, src_h): (usize, usize)) -> Rect {
        let left = self.x.min(src_w.saturating_sub(1));
        let top = self.y.min(src_h.saturating_sub(1));
        let size = |rest: usize, wanted: usize| match wanted {
            0 => rest.max(1),
            wanted => wanted.min(rest.max(1)),
        };
        Rect {
            left,
            top,
            width: size(src_w - left, self.w),
            height: size(src_h - top, self.h),
        }
    }
}

/// Limits the logging of failed page flips: a persistent error repeats with
/// every video frame.
#[derive(Debug, Default)]
struct FlipErrors {
    failed_frames: u64,
    last: Option<(&'static str, Option<i32>)>,
}

impl FlipErrors {
    /// Counts a failure. Returns true if it differs from the previous one and should be logged.
    fn failed(&mut self, stage: &'static str, errno: Option<i32>) -> bool {
        self.failed_frames += 1;
        self.last.replace((stage, errno)) != Some((stage, errno))
    }

    /// Returns the number of failed frames if the output has just started working again.
    fn succeeded(&mut self) -> Option<u64> {
        self.last.take()?;
        Some(std::mem::take(&mut self.failed_frames))
    }
}

#[derive(Debug)]
struct DrmDevice {
    /// Shared by all outputs of a card: only one open file can be the DRM master.
    file: Arc<File>,
    front: ScanoutBuffer,
    back: ScanoutBuffer,
    previous_crtc: SavedCrtc,
    active_front: bool,
    connector_id: u32,
    crtc_id: u32,
    width: usize,
    height: usize,
    pitch: usize,
    rotation: u16,
    scaling: bool,
    crop: Option<Crop>,
    last_unscaled_mismatch: Option<(usize, usize)>,
    flip_errors: FlipErrors,
}

fn create_scanout_buffer(
    fd: libc::c_int,
    width: usize,
    height: usize,
) -> std::io::Result<ScanoutBuffer> {
    let mut dumb = DumbBuffer {
        width: width as u32,
        height: height as u32,
        bpp: 32,
        ..DumbBuffer::default()
    };
    ioctl_fd(fd, DRM_IOCTL_MODE_CREATE_DUMB, &mut dumb)
        .map_err(|err| drm_error("CREATE_DUMB", err))?;

    let mut fb = AddFb {
        width: dumb.width,
        height: dumb.height,
        pitch: dumb.pitch,
        bpp: 32,
        depth: 24,
        handle: dumb.handle,
        ..AddFb::default()
    };
    if let Err(err) = ioctl_fd(fd, DRM_IOCTL_MODE_ADDFB, &mut fb) {
        let _ = ioctl_fd(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut dumb);
        return Err(drm_error("ADDFB", err));
    }

    let mut map_req = MapDumb {
        handle: dumb.handle,
        ..MapDumb::default()
    };
    if let Err(err) = ioctl_fd(fd, DRM_IOCTL_MODE_MAP_DUMB, &mut map_req) {
        let _ = ioctl_fd(fd, DRM_IOCTL_MODE_RMFB, &mut fb.fb_id);
        let _ = ioctl_fd(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut dumb);
        return Err(drm_error("MAP_DUMB", err));
    }

    let map = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            dumb.size as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            map_req.offset as libc::off_t,
        )
    };
    if map == libc::MAP_FAILED {
        let _ = ioctl_fd(fd, DRM_IOCTL_MODE_RMFB, &mut fb.fb_id);
        let _ = ioctl_fd(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut dumb);
        return Err(drm_error(
            &format!("mmap(size={}, offset={})", dumb.size, map_req.offset),
            std::io::Error::last_os_error(),
        ));
    }

    Ok(ScanoutBuffer {
        map: map.cast(),
        map_len: dumb.size as usize,
        fb_id: fb.fb_id,
        handle: dumb.handle,
        pitch: dumb.pitch as usize,
    })
}

fn destroy_scanout_buffer(fd: libc::c_int, buffer: &ScanoutBuffer) {
    unsafe { libc::munmap(buffer.map.cast(), buffer.map_len) };
    let mut fb_id = buffer.fb_id;
    let _ = ioctl_fd(fd, DRM_IOCTL_MODE_RMFB, &mut fb_id);
    let mut dumb = DumbBuffer {
        handle: buffer.handle,
        ..DumbBuffer::default()
    };
    let _ = ioctl_fd(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut dumb);
}

/// Returns the CRTC which currently drives the connector, if any.
fn connector_crtc(fd: RawFd, connector_id: u32) -> Option<u32> {
    // Asking with room for a mode avoids a slow forced probe of the connector.
    let mut mode = ModeInfo::default();
    let mut conn = Connector {
        connector_id,
        count_modes: 1,
        modes_ptr: &mut mode as *mut ModeInfo as u64,
        ..Connector::default()
    };
    ioctl_fd(fd, DRM_IOCTL_MODE_GETCONNECTOR, &mut conn).ok()?;
    if conn.encoder_id == 0 {
        return None;
    }
    let mut enc = Encoder {
        encoder_id: conn.encoder_id,
        ..Encoder::default()
    };
    ioctl_fd(fd, DRM_IOCTL_MODE_GETENCODER, &mut enc).ok()?;
    (enc.crtc_id != 0).then_some(enc.crtc_id)
}

fn read_current_crtc(fd: RawFd, crtc_id: u32, connectors: &[u32]) -> std::io::Result<SavedCrtc> {
    let mut crtc = SetCrtc {
        crtc_id,
        ..SetCrtc::default()
    };
    ioctl_fd(fd, DRM_IOCTL_MODE_GETCRTC, &mut crtc).map_err(|err| drm_error("GETCRTC", err))?;

    // GETCRTC does not report the connectors, so look for those driven by this CRTC.
    let connectors = connectors
        .iter()
        .copied()
        .filter(|id| connector_crtc(fd, *id) == Some(crtc_id))
        .collect();

    Ok(SavedCrtc {
        crtc_id,
        buffer_id: crtc.buffer_id,
        x: crtc.x,
        y: crtc.y,
        mode_valid: crtc.mode_valid,
        mode: crtc.mode,
        connectors,
    })
}

impl SavedCrtc {
    /// Builds the request which restores this state. The kernel accepts a mode only together
    /// with a framebuffer and connectors, anything less means that the CRTC was off.
    /// The request points to `self.connectors`.
    fn restore_request(&self) -> SetCrtc {
        if self.mode_valid == 0 || self.buffer_id == 0 || self.connectors.is_empty() {
            return SetCrtc {
                crtc_id: self.crtc_id,
                ..SetCrtc::default()
            };
        }
        SetCrtc {
            connectors_ptr: self.connectors.as_ptr() as u64,
            count_connectors: self.connectors.len() as u32,
            crtc_id: self.crtc_id,
            buffer_id: self.buffer_id,
            x: self.x,
            y: self.y,
            mode_valid: 1,
            mode: self.mode,
            ..SetCrtc::default()
        }
    }
}

// The mapped dumb buffers are owned by this process and only touched by the pipeline worker.
unsafe impl Send for DrmDevice {}
unsafe impl Sync for DrmDevice {}

impl DrmDevice {
    /// `used` lists the (connector, CRTC) pairs taken by other outputs of the same card.
    fn open(
        file: Arc<File>,
        used: &[(u32, u32)],
        config: &OutputConfig,
        rotation: u16,
    ) -> std::io::Result<Self> {
        let fd = file.as_raw_fd();
        let connector_name = config.connector.trim();

        let mut res = CardResources::default();
        ioctl_fd(fd, DRM_IOCTL_MODE_GETRESOURCES, &mut res)
            .map_err(|err| drm_error("GETRESOURCES(counts)", err))?;
        let mut fbs = vec![0u32; res.count_fbs as usize];
        let mut crtcs = vec![0u32; res.count_crtcs as usize];
        let mut connectors = vec![0u32; res.count_connectors as usize];
        let mut encoders = vec![0u32; res.count_encoders as usize];
        res.fb_id_ptr = fbs.as_mut_ptr() as u64;
        res.crtc_id_ptr = crtcs.as_mut_ptr() as u64;
        res.connector_id_ptr = connectors.as_mut_ptr() as u64;
        res.encoder_id_ptr = encoders.as_mut_ptr() as u64;
        ioctl_fd(fd, DRM_IOCTL_MODE_GETRESOURCES, &mut res)
            .map_err(|err| drm_error("GETRESOURCES(data)", err))?;
        let mut selected = None;
        for connector_id in connectors.iter().copied() {
            if connector_id == 0 || used.iter().any(|(id, _)| *id == connector_id) {
                continue;
            }
            let mut conn = Connector {
                connector_id,
                ..Connector::default()
            };
            if let Err(err) = ioctl_fd(fd, DRM_IOCTL_MODE_GETCONNECTOR, &mut conn) {
                if err.kind() == std::io::ErrorKind::NotFound {
                    continue;
                }
                return Err(drm_error(&format!("GETCONNECTOR(id={connector_id})"), err));
            }
            if conn.connection != DRM_MODE_CONNECTED || conn.count_modes == 0 {
                continue;
            }
            if !connector_name.is_empty()
                && !drm_connector_name(conn.connector_type, conn.connector_type_id)
                    .eq_ignore_ascii_case(connector_name)
            {
                continue;
            }
            let mut modes = vec![ModeInfo::default(); conn.count_modes as usize];
            let mut props = vec![0u32; conn.count_props as usize];
            let mut prop_values = vec![0u64; conn.count_props as usize];
            let mut encoder_ids = vec![0u32; conn.count_encoders as usize];
            conn.modes_ptr = modes.as_mut_ptr() as u64;
            conn.props_ptr = props.as_mut_ptr() as u64;
            conn.prop_values_ptr = prop_values.as_mut_ptr() as u64;
            conn.encoders_ptr = encoder_ids.as_mut_ptr() as u64;
            ioctl_fd(fd, DRM_IOCTL_MODE_GETCONNECTOR, &mut conn)
                .map_err(|err| drm_error(&format!("GETCONNECTOR(id={connector_id})"), err))?;
            let mode = modes
                .iter()
                .find(|m| m.type_ & DRM_MODE_TYPE_PREFERRED != 0)
                .copied()
                .or_else(|| {
                    modes
                        .iter()
                        .filter(|m| m.hdisplay >= m.vdisplay)
                        .max_by_key(|m| u32::from(m.hdisplay) * u32::from(m.vdisplay))
                        .copied()
                })
                .unwrap_or(modes[0]);
            // The current encoder goes first: its CRTC already drives this connector.
            let mut routes = Vec::new();
            for encoder_id in std::iter::once(conn.encoder_id).chain(encoder_ids) {
                let mut enc = Encoder {
                    encoder_id,
                    ..Encoder::default()
                };
                if encoder_id != 0 && ioctl_fd(fd, DRM_IOCTL_MODE_GETENCODER, &mut enc).is_ok() {
                    let current = if encoder_id == conn.encoder_id {
                        enc.crtc_id
                    } else {
                        0
                    };
                    routes.push((current, enc.possible_crtcs));
                }
            }
            let Some(crtc_id) = pick_crtc(&routes, &crtcs, used) else {
                continue;
            };
            selected = Some((connector_id, crtc_id, mode));
            break;
        }
        let (connector_id, crtc_id, mode) = selected.ok_or_else(|| {
            let detail = match connector_name {
                "" => String::new(),
                name => format!(" named {name}"),
            };
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no connected DRM connector{detail} with a free CRTC"),
            )
        })?;
        let width = mode.hdisplay as usize;
        let height = mode.vdisplay as usize;
        let previous_crtc = read_current_crtc(fd, crtc_id, &connectors)?;

        let front = create_scanout_buffer(fd, width, height)?;
        let back = match create_scanout_buffer(fd, width, height) {
            Ok(buffer) => buffer,
            Err(err) => {
                destroy_scanout_buffer(fd, &front);
                return Err(err);
            }
        };
        let mut set = SetCrtc {
            crtc_id,
            buffer_id: front.fb_id,
            count_connectors: 1,
            connectors_ptr: (&connector_id as *const u32) as u64,
            mode_valid: 1,
            mode,
            ..SetCrtc::default()
        };
        if let Err(err) = ioctl_fd(fd, DRM_IOCTL_MODE_SETCRTC, &mut set) {
            destroy_scanout_buffer(fd, &back);
            destroy_scanout_buffer(fd, &front);
            return Err(drm_error("SETCRTC", err));
        }
        let pitch = front.pitch;

        Ok(Self {
            file,
            front,
            back,
            previous_crtc,
            active_front: true,
            connector_id,
            crtc_id,
            width,
            height,
            pitch,
            rotation,
            scaling: config.scaling,
            crop: config.crop,
            last_unscaled_mismatch: None,
            flip_errors: FlipErrors::default(),
        })
    }

    fn write_frame(&mut self, frame: &YuvFrame) {
        let src_w = frame.width;
        let src_h = frame.height;
        if src_w == 0 || src_h == 0 {
            return;
        }
        let y_stride = src_w;
        let uv_stride = src_w / 2;
        let Rect {
            left: crop_left,
            top: crop_top,
            width: crop_w,
            height: crop_h,
        } = source_rect(
            self.crop.as_ref(),
            (src_w, src_h),
            (self.width, self.height),
            self.rotation,
        );
        let rotated_width = if matches!(self.rotation, 90 | 270) {
            crop_h
        } else {
            crop_w
        };
        let rotated_height = if matches!(self.rotation, 90 | 270) {
            crop_w
        } else {
            crop_h
        };
        let (
            unscaled_source_x,
            unscaled_target_x,
            unscaled_copy_width,
            unscaled_source_y,
            unscaled_target_y,
            unscaled_copy_height,
        ) = unscaled_copy_window(rotated_width, rotated_height, self.width, self.height);
        let rotation = self.rotation;
        let scaling = self.scaling;
        let width = self.width;
        let height = self.height;
        let pitch = self.pitch;
        let unscaled_mismatch = !scaling && (rotated_width != width || rotated_height != height);
        if unscaled_mismatch {
            let dimensions = (rotated_width, rotated_height);
            if self.last_unscaled_mismatch != Some(dimensions) {
                warn!(
                    "{} scaling is off and the {}x{} image does not match the {}x{} screen: it is centered, clipped or surrounded by black",
                    NAME,
                    rotated_width,
                    rotated_height,
                    width,
                    height
                );
                self.last_unscaled_mismatch = Some(dimensions);
            }
        } else {
            self.last_unscaled_mismatch = None;
        }
        let target_fb_id = {
            let target = if self.active_front {
                &mut self.back
            } else {
                &mut self.front
            };
            let dst = unsafe { std::slice::from_raw_parts_mut(target.map, target.map_len) };
            for y in 0..height {
                let dst_row = y * pitch;
                for x in 0..width {
                    let coords = if scaling {
                        Some(match rotation {
                            90 => (
                                crop_left + y * crop_w / height,
                                crop_top + crop_h - 1 - x * crop_h / width,
                            ),
                            180 => (
                                crop_left + crop_w - 1 - x * crop_w / width,
                                crop_top + crop_h - 1 - y * crop_h / height,
                            ),
                            270 => (
                                crop_left + crop_w - 1 - y * crop_w / height,
                                crop_top + x * crop_h / width,
                            ),
                            _ => (
                                crop_left + x * crop_w / width,
                                crop_top + y * crop_h / height,
                            ),
                        })
                    } else if x < unscaled_target_x
                        || x >= unscaled_target_x + unscaled_copy_width
                        || y < unscaled_target_y
                        || y >= unscaled_target_y + unscaled_copy_height
                    {
                        None
                    } else {
                        let rotated_x = x - unscaled_target_x + unscaled_source_x;
                        let rotated_y = y - unscaled_target_y + unscaled_source_y;
                        Some(match rotation {
                            90 => (crop_left + rotated_y, crop_top + crop_h - 1 - rotated_x),
                            180 => (
                                crop_left + crop_w - 1 - rotated_x,
                                crop_top + crop_h - 1 - rotated_y,
                            ),
                            270 => (crop_left + crop_w - 1 - rotated_y, crop_top + rotated_x),
                            _ => (crop_left + rotated_x, crop_top + rotated_y),
                        })
                    };
                    let off = dst_row + x * 4;
                    let pixel = if let Some((sx, sy)) = coords {
                        let yy = frame.y[sy * y_stride + sx] as i32;
                        let uu = frame.u[(sy / 2) * uv_stride + sx / 2] as i32 - 128;
                        let vv = frame.v[(sy / 2) * uv_stride + sx / 2] as i32 - 128;
                        let c = yy - 16;
                        let r = ((298 * c + 409 * vv + 128) >> 8).clamp(0, 255) as u8;
                        let g = ((298 * c - 100 * uu - 208 * vv + 128) >> 8).clamp(0, 255) as u8;
                        let b = ((298 * c + 516 * uu + 128) >> 8).clamp(0, 255) as u8;
                        [b, g, r, 0xff]
                    } else {
                        [0, 0, 0, 0xff]
                    };
                    dst[off..off + 4].copy_from_slice(&pixel);
                }
            }
            target.fb_id
        };

        let mut flip = PageFlip {
            crtc_id: self.crtc_id,
            fb_id: target_fb_id,
            flags: DRM_MODE_PAGE_FLIP_EVENT,
            user_data: FLIP_SEQUENCE.fetch_add(1, Ordering::Relaxed),
            ..PageFlip::default()
        };
        if let Err(err) = ioctl_fd(self.file.as_raw_fd(), DRM_IOCTL_MODE_PAGE_FLIP, &mut flip) {
            self.flip_failed("PAGE_FLIP", err);
            return;
        }

        // Never wait for the event forever: this thread also forwards the video to the car.
        let mut event = [0u8; 32]; // exactly one event
        loop {
            let mut pfd = libc::pollfd {
                fd: self.file.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            match unsafe { libc::poll(&mut pfd, 1, FLIP_TIMEOUT_MS) } {
                0 => {
                    let err = std::io::Error::from_raw_os_error(libc::ETIMEDOUT);
                    self.flip_failed("page flip event", err);
                    return;
                }
                rc if rc < 0 => {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    self.flip_failed("page flip event", err);
                    return;
                }
                _ => {}
            }
            let read = unsafe {
                libc::read(
                    self.file.as_raw_fd(),
                    event.as_mut_ptr().cast(),
                    event.len(),
                )
            };
            // struct drm_event_vblank: type, length, user_data, ...
            if read >= 16 {
                if event[8..16] != flip.user_data.to_ne_bytes() {
                    continue; // a late event of a flip given up before
                }
                self.active_front = !self.active_front;
                if let Some(frames) = self.flip_errors.succeeded() {
                    info!("{} output works again after {} failed frames", NAME, frames);
                }
                break;
            }
            let err = if read < 0 {
                std::io::Error::last_os_error()
            } else {
                std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!("short read ({read} bytes)"),
                )
            };
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            self.flip_failed("page flip event", err);
            break;
        }
    }

    fn flip_failed(&mut self, stage: &'static str, err: std::io::Error) {
        if self.flip_errors.failed(stage, err.raw_os_error()) {
            warn!(
                "{} frame not displayed, {}: {} (logged once until the output recovers or the error changes)",
                NAME, stage, err
            );
        }
    }
}

impl Drop for DrmDevice {
    fn drop(&mut self) {
        let fd = self.file.as_raw_fd();
        let mut restore = self.previous_crtc.restore_request();
        if let Err(err) = ioctl_fd(fd, DRM_IOCTL_MODE_SETCRTC, &mut restore) {
            warn!(
                "{} failed to restore CRTC {} framebuffer {}: {}",
                NAME, self.previous_crtc.crtc_id, self.previous_crtc.buffer_id, err
            );
        }
        destroy_scanout_buffer(fd, &self.back);
        destroy_scanout_buffer(fd, &self.front);
    }
}

/// Selects a CRTC not used by another output. `routes` holds the current CRTC (0 if none) and
/// the mask of possible CRTCs of each encoder.
fn pick_crtc(routes: &[(u32, u32)], crtcs: &[u32], used: &[(u32, u32)]) -> Option<u32> {
    let free = |id: u32| id != 0 && !used.iter().any(|(_, crtc)| *crtc == id);
    routes
        .iter()
        .map(|(current, _)| *current)
        .find(|id| free(*id))
        .or_else(|| {
            routes.iter().find_map(|(_, possible)| {
                crtcs
                    .iter()
                    .take(32)
                    .enumerate()
                    .find_map(|(idx, id)| (possible & (1 << idx) != 0 && free(*id)).then_some(*id))
            })
        })
}

fn open_card(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC)
        .open(path)
}

/// Builds the connector name used by the kernel, as listed in `/sys/class/drm`.
fn drm_connector_name(connector_type: u32, connector_type_id: u32) -> String {
    let prefix = match connector_type {
        1 => "VGA",
        2 => "DVI-I",
        3 => "DVI-D",
        4 => "DVI-A",
        5 => "Composite",
        6 => "SVIDEO",
        7 => "LVDS",
        8 => "Component",
        9 => "DIN",
        10 => "DP",
        11 => "HDMI-A",
        12 => "HDMI-B",
        13 => "TV",
        14 => "eDP",
        15 => "Virtual",
        16 => "DSI",
        17 => "DPI",
        18 => "Writeback",
        19 => "SPI",
        20 => "USB",
        _ => "Unknown",
    };
    format!("{prefix}-{connector_type_id}")
}

#[derive(Debug)]
struct ConfiguredOutput {
    channel: u8,
    device: DrmDevice,
}

fn drm_error(stage: &str, err: std::io::Error) -> std::io::Error {
    std::io::Error::new(err.kind(), format!("{stage}: {err}"))
}

/// Centers an unscaled image on the target. Returns the first source column, the first target
/// column and the number of columns to copy, then the same for the rows.
pub(crate) fn unscaled_copy_window(
    rotated_width: usize,
    rotated_height: usize,
    target_width: usize,
    target_height: usize,
) -> (usize, usize, usize, usize, usize, usize) {
    let copy_width = rotated_width.min(target_width);
    let copy_height = rotated_height.min(target_height);
    (
        (rotated_width - copy_width) / 2,
        (target_width - copy_width) / 2,
        copy_width,
        (rotated_height - copy_height) / 2,
        (target_height - copy_height) / 2,
        copy_height,
    )
}

fn ioctl_fd<T>(fd: RawFd, request: libc::c_ulong, data: &mut T) -> std::io::Result<()> {
    // `libc::Ioctl` is `c_ulong` on glibc but `c_int` on musl; the kernel only looks at the
    // lower 32 bits of the request, so the cast is lossless.
    #[allow(clippy::unnecessary_cast)]
    let rc = unsafe { libc::ioctl(fd, request as libc::Ioctl, data as *mut T) };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

static DEVICES: LazyLock<Mutex<Vec<ConfiguredOutput>>> = LazyLock::new(|| Mutex::new(Vec::new()));

#[derive(Debug, Clone)]
pub struct OutputConfig {
    /// Name used in the logs.
    pub id: String,
    /// DRM card node.
    pub path: PathBuf,
    /// Connector name, e.g. `HDMI-A-1`; the first connected one if empty.
    pub connector: String,
    /// Video channel to show.
    pub channel: u8,
    /// Clockwise, in degrees.
    pub rotation: u16,
    pub scaling: bool,
    pub crop: Option<Crop>,
}

/// Replaces the active outputs. Returns the screen size of each one, `None` if it does not work.
pub fn configure(configs: Vec<OutputConfig>) -> Vec<Option<(usize, usize)>> {
    let Ok(mut devices) = DEVICES.lock() else {
        return vec![None; configs.len()];
    };
    devices.clear();
    let mut sizes = Vec::with_capacity(configs.len());
    let mut cards: Vec<(PathBuf, Arc<File>)> = Vec::new();
    for config in configs {
        let rotation = match config.rotation {
            0 | 90 | 180 | 270 => config.rotation,
            invalid => {
                warn!(
                    "{} output {} has unsupported rotation {}; using 0 degrees",
                    NAME, config.id, invalid
                );
                0
            }
        };
        // Different paths may lead to the same card, e.g. /dev/dri/by-path links.
        let card_path = std::fs::canonicalize(&config.path).unwrap_or(config.path.clone());
        let card = match cards.iter().find(|(path, _)| *path == card_path) {
            Some((_, file)) => Ok(file.clone()),
            None => open_card(&card_path).map(|file| {
                let file = Arc::new(file);
                cards.push((card_path, file.clone()));
                file
            }),
        };
        let device = card.and_then(|file| {
            let used: Vec<(u32, u32)> = devices
                .iter()
                .filter(|output| Arc::ptr_eq(&output.device.file, &file))
                .map(|output| (output.device.connector_id, output.device.crtc_id))
                .collect();
            DrmDevice::open(file, &used, &config, rotation)
        });
        match device {
            Ok(device) => {
                info!(
                    "{} <green>output {}</>: {}x{} rotation={} scaling={} crop={} on {}",
                    NAME,
                    config.id,
                    device.width,
                    device.height,
                    device.rotation,
                    device.scaling,
                    device.crop.is_some(),
                    config.path.display()
                );
                sizes.push(Some((device.width, device.height)));
                devices.push(ConfiguredOutput {
                    channel: config.channel,
                    device,
                });
            }
            Err(err) => {
                sizes.push(None);
                warn!(
                    "{} failed to initialize output {} on {}: {}; output disabled for this session",
                    NAME,
                    config.id,
                    config.path.display(),
                    err
                );
            }
        }
    }
    sizes
}

/// Closes all outputs and gives the screens back to the console.
pub fn disable() {
    if let Ok(mut devices) = DEVICES.lock() {
        devices.clear();
    }
}

/// Shows a decoded frame on the outputs of `channel`. Blocks until the frame is on the screen.
pub fn submit_frame(channel: u8, frame: &YuvFrame) {
    if let Ok(mut devices) = DEVICES.lock() {
        for output in devices.iter_mut() {
            if output.channel == channel {
                output.device.write_frame(frame);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_numbers_match_struct_sizes() {
        fn size(request: libc::c_ulong) -> usize {
            ((request >> 16) & 0x3fff) as usize
        }
        use std::mem::size_of;
        assert_eq!(
            size(DRM_IOCTL_MODE_GETRESOURCES),
            size_of::<CardResources>()
        );
        assert_eq!(size(DRM_IOCTL_MODE_GETCRTC), size_of::<SetCrtc>());
        assert_eq!(size(DRM_IOCTL_MODE_SETCRTC), size_of::<SetCrtc>());
        assert_eq!(size(DRM_IOCTL_MODE_GETENCODER), size_of::<Encoder>());
        assert_eq!(size(DRM_IOCTL_MODE_GETCONNECTOR), size_of::<Connector>());
        assert_eq!(size(DRM_IOCTL_MODE_ADDFB), size_of::<AddFb>());
        assert_eq!(size(DRM_IOCTL_MODE_CREATE_DUMB), size_of::<DumbBuffer>());
        assert_eq!(size(DRM_IOCTL_MODE_MAP_DUMB), size_of::<MapDumb>());
        assert_eq!(size(DRM_IOCTL_MODE_PAGE_FLIP), size_of::<PageFlip>());
    }

    #[test]
    fn outputs_of_one_card_get_different_crtcs() {
        let crtcs = [10, 11, 12];
        // the CRTC already driving the connector is kept
        assert_eq!(pick_crtc(&[(11, 0b111)], &crtcs, &[]), Some(11));
        // unless another output has taken it
        assert_eq!(pick_crtc(&[(11, 0b111)], &crtcs, &[(1, 11)]), Some(10));
        // an inactive connector gets the first possible free one
        assert_eq!(pick_crtc(&[(0, 0b110)], &crtcs, &[(1, 11)]), Some(12));
        assert_eq!(pick_crtc(&[(0, 0b010)], &crtcs, &[(1, 11)]), None);
        assert_eq!(pick_crtc(&[], &crtcs, &[]), None);
    }

    #[test]
    fn restore_sets_a_mode_only_with_framebuffer_and_connectors() {
        let mut saved = SavedCrtc {
            crtc_id: 7,
            buffer_id: 5,
            x: 0,
            y: 0,
            mode_valid: 1,
            mode: ModeInfo::default(),
            connectors: vec![32],
        };
        let request = saved.restore_request();
        assert_eq!((request.mode_valid, request.count_connectors), (1, 1));
        assert_eq!((request.crtc_id, request.buffer_id), (7, 5));

        saved.connectors.clear();
        let request = saved.restore_request();
        assert_eq!((request.mode_valid, request.count_connectors), (0, 0));
        assert_eq!((request.crtc_id, request.buffer_id), (7, 0));
    }

    #[test]
    fn repeated_flip_errors_are_logged_once() {
        let mut errors = FlipErrors::default();
        assert_eq!(errors.succeeded(), None);
        assert!(errors.failed("PAGE_FLIP", Some(libc::EBUSY)));
        assert!(!errors.failed("PAGE_FLIP", Some(libc::EBUSY)));
        assert!(errors.failed("PAGE_FLIP", Some(libc::EACCES)));
        assert_eq!(errors.succeeded(), Some(3));
        assert_eq!(errors.succeeded(), None);
        assert!(errors.failed("PAGE_FLIP", Some(libc::EACCES)));
    }

    #[test]
    fn yuv_conversion_constants_are_bt601_limited_range() {
        let c = 235 - 16;
        assert_eq!(((298 * c + 128) >> 8).clamp(0, 255), 255);
        assert_eq!(((298 * 0 + 128) >> 8).clamp(0, 255), 0);
    }

    #[test]
    fn connector_names_match_the_kernel() {
        assert_eq!(drm_connector_name(11, 2), "HDMI-A-2");
        assert_eq!(drm_connector_name(16, 1), "DSI-1");
        assert_eq!(drm_connector_name(10, 1), "DP-1");
    }

    fn rect(left: usize, top: usize, width: usize, height: usize) -> Rect {
        Rect {
            left,
            top,
            width,
            height,
        }
    }

    #[test]
    fn empty_crop_removes_margins_and_keeps_the_output_aspect_ratio() {
        let crop = Crop {
            width_margin: 270,
            height_margin: 344,
            ..Crop::default()
        };
        assert_eq!(
            crop.rect((1920, 1080), (400, 1280), 270),
            rect(135, 282, 1650, 515)
        );
        // the same image on an unrotated output
        assert_eq!(
            crop.rect((1920, 1080), (1280, 400), 0),
            rect(135, 282, 1650, 515)
        );
        // an image too wide for the output loses its sides
        assert_eq!(
            Crop::default().rect((1920, 1080), (1000, 1000), 0),
            rect(420, 0, 1080, 1080)
        );
    }

    #[test]
    fn explicit_crop_matches_map_album_art_semantics() {
        let mut crop = Crop {
            mode: CropMode::Percent,
            x: 25,
            y: 25,
            w: 50,
            h: 50,
            ..Crop::default()
        };
        assert_eq!(
            crop.rect((800, 480), (400, 240), 0),
            rect(200, 120, 400, 240)
        );
        crop = Crop {
            mode: CropMode::Pixel,
            x: 275,
            y: 115,
            w: 250,
            h: 230,
            ..Crop::default()
        };
        assert_eq!(
            crop.rect((800, 480), (400, 240), 0),
            rect(275, 115, 250, 230)
        );
        // never outside of the frame
        crop.w = 9999;
        crop.y = 9999;
        assert_eq!(crop.rect((800, 480), (400, 240), 0), rect(275, 479, 525, 1));
    }

    #[test]
    fn full_frame_without_crop() {
        assert_eq!(
            source_rect(None, (1920, 1080), (400, 1280), 270),
            rect(0, 0, 1920, 1080)
        );
    }

    #[test]
    fn unscaled_copy_leaves_black_remainder_for_smaller_crop() {
        assert_eq!(
            unscaled_copy_window(380, 1260, 400, 1280),
            (0, 10, 380, 0, 10, 1260)
        );
    }

    #[test]
    fn unscaled_copy_clips_larger_crop_to_target() {
        assert_eq!(
            unscaled_copy_window(420, 1300, 400, 1280),
            (10, 0, 400, 10, 0, 1280)
        );
    }
}
