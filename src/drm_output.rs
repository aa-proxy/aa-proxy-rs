//! Direct DRM/KMS output for decoded Android Auto video frames.
//!
//! This is intentionally a small legacy-KMS path: one connected connector, one CRTC,
//! and one dumb XRGB8888 framebuffer. It avoids X11/Wayland and only exists when the
//! HDMI output option is enabled.

use rusty_h264::YuvFrame;
use simplelog::*;
use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

const DRM_MODE_CONNECTED: u32 = 1;
const DRM_MODE_TYPE_PREFERRED: u32 = 1 << 3;
const DRM_IOCTL_MODE_GETRESOURCES: libc::c_ulong = 0xc04064a0;
const DRM_IOCTL_MODE_SETCRTC: libc::c_ulong = 0xc06864a2;
const DRM_IOCTL_MODE_GETENCODER: libc::c_ulong = 0xc01864a6;
const DRM_IOCTL_MODE_GETCONNECTOR: libc::c_ulong = 0xc05064a7;
const DRM_IOCTL_MODE_ADDFB: libc::c_ulong = 0xc01c64ae;
const DRM_IOCTL_MODE_RMFB: libc::c_ulong = 0xc00464af;
const DRM_IOCTL_MODE_CREATE_DUMB: libc::c_ulong = 0xc02064b2;
const DRM_IOCTL_MODE_MAP_DUMB: libc::c_ulong = 0xc01064b3;
const DRM_IOCTL_MODE_DESTROY_DUMB: libc::c_ulong = 0xc00464b4;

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
    connector_id: u32,
    encoder_id: u32,
    connector_type: u32,
    connector_type_id: u32,
    connection: u32,
    mm_width: u32,
    mm_height: u32,
    subpixel: u32,
    count_modes: u32,
    count_props: u32,
    count_encoders: u32,
    modes_ptr: u64,
    props_ptr: u64,
    prop_values_ptr: u64,
    encoders_ptr: u64,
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
#[derive(Default, Copy, Clone)]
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
    crtc_id: u32,
    buffer_id: u32,
    x: u32,
    y: u32,
    count_connectors: u32,
    connectors_ptr: u64,
    mode_valid: u32,
    mode: ModeInfo,
}

#[repr(C)]
#[derive(Default)]
struct AddFb {
    width: u32,
    height: u32,
    pitch: u32,
    bpp: u32,
    depth: u32,
    handle: u32,
    fb_id: u32,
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

#[derive(Debug)]
struct DrmDevice {
    file: File,
    map: *mut u8,
    map_len: usize,
    fb_id: u32,
    handle: u32,
    width: usize,
    height: usize,
    pitch: usize,
}

// The mapped dumb buffer is owned by this process and only touched by the pipeline worker.
unsafe impl Send for DrmDevice {}
unsafe impl Sync for DrmDevice {}

impl DrmDevice {
    fn open(path: &Path) -> std::io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(path)?;
        let fd = file.as_raw_fd();

        let mut res = CardResources::default();
        ioctl_fd(fd, DRM_IOCTL_MODE_GETRESOURCES, &mut res)?;
        let mut connectors = vec![0u32; res.count_connectors as usize];
        let mut crtcs = vec![0u32; res.count_crtcs as usize];
        res.connector_id_ptr = connectors.as_mut_ptr() as u64;
        res.crtc_id_ptr = crtcs.as_mut_ptr() as u64;
        ioctl_fd(fd, DRM_IOCTL_MODE_GETRESOURCES, &mut res)?;

        let mut selected = None;
        for connector_id in connectors.iter().copied() {
            let mut conn = Connector {
                connector_id,
                ..Connector::default()
            };
            ioctl_fd(fd, DRM_IOCTL_MODE_GETCONNECTOR, &mut conn)?;
            if conn.connection != DRM_MODE_CONNECTED || conn.count_modes == 0 {
                continue;
            }
            let mut modes = vec![ModeInfo::default(); conn.count_modes as usize];
            conn.modes_ptr = modes.as_mut_ptr() as u64;
            ioctl_fd(fd, DRM_IOCTL_MODE_GETCONNECTOR, &mut conn)?;
            let mode = modes
                .iter()
                .find(|m| m.type_ & DRM_MODE_TYPE_PREFERRED != 0)
                .copied()
                .unwrap_or(modes[0]);
            let mut crtc_id = 0;
            if conn.encoder_id != 0 {
                let mut enc = Encoder {
                    encoder_id: conn.encoder_id,
                    ..Encoder::default()
                };
                if ioctl_fd(fd, DRM_IOCTL_MODE_GETENCODER, &mut enc).is_ok() {
                    crtc_id = enc.crtc_id;
                    if crtc_id == 0 {
                        crtc_id = crtcs
                            .iter()
                            .enumerate()
                            .find_map(|(idx, id)| {
                                (enc.possible_crtcs & (1 << idx) != 0).then_some(*id)
                            })
                            .unwrap_or(0);
                    }
                }
            }
            if crtc_id == 0 {
                continue;
            }
            selected = Some((connector_id, crtc_id, mode));
            break;
        }
        let (connector_id, crtc_id, mode) = selected.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "no connected DRM connector")
        })?;
        let width = mode.hdisplay as usize;
        let height = mode.vdisplay as usize;

        let mut dumb = DumbBuffer {
            width: width as u32,
            height: height as u32,
            bpp: 32,
            ..DumbBuffer::default()
        };
        ioctl_fd(fd, DRM_IOCTL_MODE_CREATE_DUMB, &mut dumb)?;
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
            return Err(err);
        }
        let mut map_req = MapDumb {
            handle: dumb.handle,
            ..MapDumb::default()
        };
        if let Err(err) = ioctl_fd(fd, DRM_IOCTL_MODE_MAP_DUMB, &mut map_req) {
            let _ = ioctl_fd(fd, DRM_IOCTL_MODE_RMFB, &mut fb.fb_id);
            let _ = ioctl_fd(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut dumb);
            return Err(err);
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
            return Err(std::io::Error::last_os_error());
        }
        let mut set = SetCrtc {
            crtc_id,
            buffer_id: fb.fb_id,
            count_connectors: 1,
            connectors_ptr: (&connector_id as *const u32) as u64,
            mode_valid: 1,
            mode,
            ..SetCrtc::default()
        };
        if let Err(err) = ioctl_fd(fd, DRM_IOCTL_MODE_SETCRTC, &mut set) {
            unsafe { libc::munmap(map, dumb.size as usize) };
            let _ = ioctl_fd(fd, DRM_IOCTL_MODE_RMFB, &mut fb.fb_id);
            let _ = ioctl_fd(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut dumb);
            return Err(err);
        }

        Ok(Self {
            file,
            map: map.cast(),
            map_len: dumb.size as usize,
            fb_id: fb.fb_id,
            handle: dumb.handle,
            width,
            height,
            pitch: dumb.pitch as usize,
        })
    }

    fn write_frame(&mut self, frame: &YuvFrame) {
        let src_w = frame.width;
        let src_h = frame.height;
        if src_w == 0 || src_h == 0 {
            return;
        }
        let dst = unsafe { std::slice::from_raw_parts_mut(self.map, self.map_len) };
        let y_stride = src_w;
        let uv_stride = src_w / 2;
        for y in 0..self.height {
            let sy = y * src_h / self.height;
            let dst_row = y * self.pitch;
            for x in 0..self.width {
                let sx = x * src_w / self.width;
                let yy = frame.y[sy * y_stride + sx] as i32;
                let uu = frame.u[(sy / 2) * uv_stride + sx / 2] as i32 - 128;
                let vv = frame.v[(sy / 2) * uv_stride + sx / 2] as i32 - 128;
                let c = yy - 16;
                let r = ((298 * c + 409 * vv + 128) >> 8).clamp(0, 255) as u8;
                let g = ((298 * c - 100 * uu - 208 * vv + 128) >> 8).clamp(0, 255) as u8;
                let b = ((298 * c + 516 * uu + 128) >> 8).clamp(0, 255) as u8;
                let off = dst_row + x * 4;
                dst[off..off + 4].copy_from_slice(&[b, g, r, 0xff]);
            }
        }
    }
}

impl Drop for DrmDevice {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.map.cast(), self.map_len) };
        let fd = self.file.as_raw_fd();
        let mut fb = self.fb_id;
        let _ = ioctl_fd(fd, DRM_IOCTL_MODE_RMFB, &mut fb);
        let mut dumb = DumbBuffer {
            handle: self.handle,
            ..DumbBuffer::default()
        };
        let _ = ioctl_fd(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut dumb);
    }
}

fn ioctl_fd<T>(fd: RawFd, request: libc::c_ulong, data: &mut T) -> std::io::Result<()> {
    let rc = unsafe { libc::ioctl(fd, request, data as *mut T) };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

static DEVICE: LazyLock<Mutex<Option<DrmDevice>>> = LazyLock::new(|| Mutex::new(None));
static DEVICE_PATH: LazyLock<Mutex<Option<PathBuf>>> = LazyLock::new(|| Mutex::new(None));
static CHANNELS: LazyLock<Mutex<HashSet<u8>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

pub fn configure(path: &Path, channels: impl IntoIterator<Item = u8>) -> bool {
    let channels: HashSet<u8> = channels.into_iter().collect();
    if let Ok(mut guard) = CHANNELS.lock() {
        *guard = channels;
    }
    let Ok(mut device) = DEVICE.lock() else {
        return false;
    };
    let requested_path = path.to_path_buf();
    if device.is_some() {
        let same_path = DEVICE_PATH.lock().ok().and_then(|current| current.clone())
            == Some(requested_path.clone());
        if same_path {
            return true;
        }
        *device = None;
    }
    match DrmDevice::open(path) {
        Ok(dev) => {
            info!(
                "<green>HDMI DRM/KMS:</> {}x{} on {}",
                dev.width,
                dev.height,
                path.display()
            );
            *device = Some(dev);
            if let Ok(mut current) = DEVICE_PATH.lock() {
                *current = Some(requested_path);
            }
            true
        }
        Err(err) => {
            warn!(
                "<yellow>HDMI DRM/KMS:</> failed to initialize {}: {}; HDMI output disabled for this session",
                path.display(),
                err
            );
            false
        }
    }
}

pub fn disable() {
    if let Ok(mut channels) = CHANNELS.lock() {
        channels.clear();
    }
    if let Ok(mut device) = DEVICE.lock() {
        *device = None;
    }
    if let Ok(mut current) = DEVICE_PATH.lock() {
        *current = None;
    }
}

pub fn submit_frame(channel: u8, frame: &YuvFrame) {
    let selected = CHANNELS
        .lock()
        .map(|channels| channels.contains(&channel))
        .unwrap_or(false);
    if !selected {
        return;
    }
    if let Ok(mut device) = DEVICE.lock() {
        if let Some(device) = device.as_mut() {
            device.write_frame(frame);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn yuv_conversion_constants_are_bt601_limited_range() {
        let c = 235 - 16;
        assert_eq!(((298 * c + 128) >> 8).clamp(0, 255), 255);
        assert_eq!(((298 * 0 + 128) >> 8).clamp(0, 255), 0);
    }
}
