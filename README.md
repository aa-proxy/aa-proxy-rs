# 🛸 aa-proxy-rs

[![Discord](https://img.shields.io/discord/1358047273434615968?style=for-the-badge&logo=discord&logoColor=white&label=Discord&labelColor=%235865F2&color=%231825A2)](https://discord.gg/c7JKdwHyZu)

## About
This project is a DIY proxy tool that bridges a wireless Android phone with a USB-connected car head unit to enable the use of Android Auto.
Originally derived from the [WirelessAndroidAutoDongle](https://github.com/nisargjhaveri/WirelessAndroidAutoDongle) project (specifically as
a replacement for its `aawgd` component), it has since evolved into an independent and self-contained solution with its own development direction.

The project initially focused on supporting the Raspberry Pi, but has since grown to include other platforms as well.

![Hardware overview](images/aa-proxy-rs.webp)
*Sample Connection Diagram – Raspberry Pi Zero 2 W*

## Features
- **Reliable and safe** – written in [Rust](https://www.rust-lang.org/), minimizing memory-related bugs and crashes
- **High performance** – uses modern [io_uring](https://kernel.dk/io_uring.pdf) kernel API for efficient I/O handling
- [Companion app](https://aa-proxy.github.io/docs/companion-app)
- **Dual I/O backend** – modern `tokio` backend alongside optional `io_uring` support for compatibility with older Linux kernels
- **Automatic reconnection** – attempts to recover Android Auto connection in all failure scenarios
- **Transfer monitoring** – displays bandwidth usage and real-time transfer statistics
- **[Embedded web interface](#embedded-web-interface)** – lightweight UI for status and control
- **Stall detection** – detects and handles stalled data transfers
- **[MITM (Man-in-the-Middle) mode](#mitm-mode)** – supports advanced tweaks and modifications:
  - DPI change
  - **[Google Maps EV Routing](#google-maps-ev-routing)** – allows EV-specific navigation features
  - Remove tap restriction
  - Disable media sink
  - Disable TTS sink
  - Video in motion
  - Enable developer mode
  - Detects user-initiated `Disconnect` on phone and prevents auto-reconnect
  - `Waze` workaround for LHT (Left-Hand Traffic) countries
  - **Per-vehicle SDR UI override profiles** – patch AA UI margins and content insets for specific head units and phone combinations
  - **Media stream inspection** – tap decrypted AA video/audio stream via TCP (`media_dump_base_port`) for use in VLC, mpv, etc.
  - **Injected display support** – define auxiliary/cluster displays with custom FPS, DPI, touchscreen support, and startup actions
  - **Media tap registry & reverse bridge** – dynamically expose media streams to [companion app](https://aa-proxy.github.io/docs/companion-app) via reverse TCP bridge
  - **Album art injection** – override album artwork from static images, uploads, or live injected display frames
  - **[Video overlay](#video-overlay)** – draw any live text (e.g. OBD values, board temperature, alerts) on top of the Android Auto video; opt-in via `overlay_enabled`
  - **Event injection** – key event injection via `/inject_event` and rotary controller support via `/inject_rotary`
  - **WASM scripting** – write hooks that modify AA packets on the fly via `wasmtime`
    - Persistent script state and lifecycle hooks
    - Each hook can write state files in its own private folder, preopened as `.`
    - Configurable resource limits and hooks directory
    - Web UI integration for per-script configuration
    - Scripts can call the local REST API and push events over WebSocket
    - Disabled on ARMv6 / RPi Zero W
  - **BT SCO/eSCO call audio bridge** – routes phone call audio through Android Auto media/microphone channels with echo control and resampling
  - **Vendor Extension Channel (VEC)** – packet-level extension channel integrated with REST, WebSocket, and WASM hooks
  - **Speed & odometry** – speed data collection (`/speed` endpoint), odometer injection (`/odometer`), and tire pressure injection (`/tire-pressure`) via REST API
  - **Live GPS location** – head unit GPS position streamed over WebSocket (`/ws/location`, config option `collect_location`)
  - **Media button interception** – short press re-injects a clean click; long press triggers a configurable script (`hu_button_handler`)
  - **Packet debug mode** – fine-grained packet inspection with protobuf decoding, filtering, and payload truncation
- **Wired USB phone mode** – works without the Bluetooth handshake or Wi-Fi pairing
- **[Support for Google's Desktop Head Unit (DHU)](#connecting-to-desktop-head-unit-dhu)** – ideal for debugging and development
- **OTA updates** – SWUpdate over-the-air update support for all Raspberry Pi and AAWireless boards, including TCP reverse bridge for companion app updates

## Current project status
After extensive stress testing and continuous development, the project has reached a level of stability that meets its original goals.
I now use it almost daily in my own car and continue to fix any issues that come up to ensure a smooth and reliable experience.<br>
There's also a great and supportive community on Discord built around this project. If you'd like to join, ask questions, or get help,
feel free to connect with us on the [aa-proxy Discord](https://discord.gg/c7JKdwHyZu) server.

## Supported Hardware
This project is currently tested and built for the following boards that support USB OTG:
- Raspberry Pi Zero W
- Raspberry Pi Zero 2 W
- Raspberry Pi 3 A+
- Raspberry Pi 4
- Raspberry Pi 5
- AAWireless 1
- [AAWireless TWO](https://www.aawireless.io/en/products/aawireless-two)
- AAWireless 3
- [Radxa Zero 3W](https://radxa.com/products/zeros/zero3w/)
- [MilkV DuoS](https://milkv.io/duo-s)
- Orange Pi Zero 2W

Community ports (**not official**, made and maintained by other people):
- Carlinkit U2AC "AutoKit" (see [details](https://aa-proxy.github.io/docs/supported-hardware#carlinkit-u2ac-autokit))
- Generic Ingenic X1600 / AIC8800D80 dongles (see [details](https://aa-proxy.github.io/docs/supported-hardware#generic-ingenic-x1600-aic8800d80-dongles))

More details: https://aa-proxy.github.io/docs/supported-hardware

> [!NOTE]
> **Raspberry Pi 3 B+ is _not_ supported** due to the lack of USB OTG support.

> [!WARNING]
> - **2.4GHz Wi-Fi is being deprecated by Google** and is no longer a reliable long-term solution.  
>   Newer head units with higher resolutions (e.g. Full HD displays in some Kia/Hyundai models) require **5GHz Wi-Fi**
>   to function **with full resolution support**.  
>   Only boards with 5GHz-capable Wi-Fi chips will be able to utilize the full display resolution.  
>   Simply changing the DPI will not solve this limitation.
>
> - Additionally, **2.4GHz Wi-Fi can interfere with Bluetooth**, since both operate on the same frequency band.  
>   This can occasionally cause connection issues — especially during the initial pairing phase when both Wi-Fi and Bluetooth are active.
>   The problem is particularly noticeable on devices like the **Raspberry Pi Zero 2 W**.

In theory, support can be extended to other hardware platforms in the future, as long as the following basic requirements are met:
- USB OTG or USB Gadget mode support
- Wi-Fi and Bluetooth (either built-in or via external adapters)

Some work is already underway to bring support to more hardware platforms. For the latest updates or specific questions, feel free to ask on Discord.

The latest stable SD card images are available on the [Releases page](https://github.com/manio/aa-proxy-rs/releases).

## First-time Connection
1. Connect your phone to the car head unit using a USB cable and verify that Android Auto starts successfully. Then disconnect the phone.
2. Connect the board to the car using a data-capable USB cable and ensure you use the USB OTG-enabled port on the board:
   - **Raspberry Pi Zero W** and **Raspberry Pi Zero 2 W**: Use the second micro-USB port labeled "USB" (not the one labeled "PWR").
   - **Raspberry Pi 3 A+**: Use the only USB-A port with a USB-A to USB-A cable.
   - **Raspberry Pi 4**: Use the USB-C port normally used to power the board.
3. Open Bluetooth settings on your phone and pair with the new device named `aa-proxy-*`.
4. After pairing, your phone should automatically connect via Wi-Fi, and the dongle will connect to the head unit via USB, starting Android Auto on the car screen.

From the next time onward, the system should automatically connect to your phone and start Android Auto without additional steps.

> [!WARNING]
> For convenience during the initial setup, SSH access is enabled by default and the device uses a predefined Wi-Fi password.
> **It is strongly recommended to change these defaults and/or disable SSH access for security reasons.**

> [!NOTE]
> 📶 **Default Wi-Fi credentials:**  
> SSID: `aa-proxy`  
> WPA password: `aa-proxy`  
>
> 🔐 **Default SSH credentials:**  
> User: `root`  
> Password: `password`  
>
> See below for instructions on how to connect to the device's Wi-Fi network.
>
> The Wi-Fi password (`wpa_passphrase`) must be 8 to 63 printable ASCII characters. The web interface
> refuses other values. If `config.toml` is edited by hand and contains an invalid password, the
> default password `aa-proxy` is used instead (with an error in the log), so the device stays reachable.

## Status LED
If the board has a status LED, aa-proxy-rs uses it to show the connection status.
At startup it looks for `/sys/class/leds/aa-proxy`: when it exists the LED is driven,
otherwise nothing happens, so boards without a LED work as usual.

| Status | LED | When |
|---|---|---|
| Waiting | heartbeat (double pulse) | Bluetooth/Wi-Fi handshake in progress |
| Connecting | slow blink (500/500 ms) | handshake done, USB being set up |
| Connected | steady on | session running |
| Error | fast blink (100/100 ms) | last attempt failed, until the next connection |

AAWireless boards (RGB LEDs) keep their own behavior: green heartbeat while waiting, steady blue when connected.

To enable it on another board, give the LED the label `aa-proxy` in the device tree
(the kernel needs `CONFIG_LEDS_GPIO` and the `heartbeat`, `timer` and `default-on` triggers):

```dts
leds {
	compatible = "gpio-leds";

	led-0 {
		label = "aa-proxy";
		gpios = <&pio 2 13 GPIO_ACTIVE_HIGH>; /* PC13 */
	};
};
```

On boot the log tells whether the LED was found (`single LED detected` or
`no /sys/class/leds/aa-proxy LED found`).

## Embedded Web Interface
When you connect to the device's WiFi network, you can access the web interface, which is available by default at: [http://10.0.0.1](http://10.0.0.1).

> [!WARNING]
> If you want to connect to the device (e.g. via the web interface or SSH) **while Android Auto is running**, it won't be accessible from your phone. In that case, you have two options:
> - Use a different device, such as a laptop or another phone, to connect to the device’s Wi-Fi network.
> - Or stop Android Auto temporarily, for example by:
>   - Enabling airplane mode, then enabling Wi-Fi only and connecting manually, **or**
>   - Disabling both Wi-Fi and Bluetooth, waiting a moment, then re-enabling Wi-Fi and connecting manually.
>
> If you're still having trouble connecting, try disabling MAC address randomization.
> [This guide](https://help.kings.edu/hc/en-us/articles/4406119218455-How-to-Disable-Randomized-MAC-Addresses-on-Android) provides clear instructions on how to do it on Android.

Using the web interface, you can configure all settings that are also available in `/etc/aa-proxy-rs/config.toml`:

![Webserver preview](images/webserver.png)

You can also download logs with a single click. The **Console Logs** page shows
the recent log lines live, see [Console logs](#console-logs).

## MITM mode
Man-in-the-middle mode support has been added recently. This is the mode which allows to change the data passed between the HU and the phone.
Separate encrypted connections are made to each device to be able to see or modify the data passed between HU and MD.<br>
This is opening new possibilities like, e.g., forcing HU to specific DPI, adding EV capabilities to HU/cars which doesn't support this Google Maps feature.<br>
All the above is not currently supported but should be possible and easier with this mode now implemented.<br>
To have this mode working you need enable `mitm` option in configuration and provide certificate and private key for communication for both ends/devices.
Default directory where the keys are search for is: `/etc/aa-proxy-rs/`, and the following file set needs to be there:<br>
- hu_key.pem
- hu_cert.pem
- md_key.pem
- md_cert.pem
- galroot_cert.pem

I will not add these files into this repository to avoid potential problems. You can find it in other places, or even other git repos, like:<br>
- https://github.com/tomasz-grobelny/AACS/tree/master/AAServer/ssl
- https://github.com/tomasz-grobelny/AACS/tree/master/AAClient/ssl
- https://github.com/lucalewin/vehiculum/tree/main/src/server/cert
- https://github.com/lucalewin/vehiculum/tree/main/src/client/cert
- https://github.com/borconi/headunit/blob/master/jni/hu_ssl.h#L29

Special thanks to [@gamelaster](https://github.com/gamelaster/) for the help, support and his [OpenGAL Proxy](https://github.com/gamelaster/opengal_proxy) project.

### DPI settings
Thanks to above MITM mode a DPI setting of the car HU can be forced/replaced. This way we can change the hardcoded value to our own. This is allowing to view more data (at cost of readability/font size).<br>
Example with Google Maps, where a `Report` button is available after changing this value:

|160 DPI (default)|130 DPI|
|---|---|
|![](images/160dpi.png)|![](images/130dpi.png)

### Video overlay
aa-proxy-rs can draw a small text box with any text you provide directly on the main Android Auto video. The data source is up to you: OBD values from a dongle are one example, others are board temperature and load, sensor readings or alerts.
The phone video is decoded, the text is rendered and the stream is re-encoded to H.264 Constrained Baseline, using either a pure-Rust software codec
(no external programs, system libraries or kernel configuration needed) or hardware acceleration via Linux V4L2 M2M on supported boards (e.g. Raspberry Pi 3/4/Zero 2 W with `bcm2835-codec`; the Raspberry Pi 5 is **not** supported, it has no hardware H.264 encoder).

<img src="images/overlay1.png" width="33%"> <img src="images/overlay2.png" width="33%"> <img src="images/overlay3.png" width="33%">

**It is disabled by default** and does not touch the video path unless you enable it in `config.toml` (it requires `mitm = true`):
```toml
overlay_enabled = true
# optional, these are the defaults:
overlay_text_path = "/dev/shm/overlay.json"
overlay_font_path = ""   # path to a .ttf font, empty = built-in bitmap font (see below)
overlay_hw_accel = "none" # "none" (default pure-Rust software), "auto" (detect V4L2 M2M codecs, then Sophgo CVI), "v4l2", or "cvi"
overlay_v4l2_decoder = "" # optional explicit V4L2 decoder device (e.g. "/dev/video10" on Raspberry Pi)
overlay_v4l2_encoder = "" # optional explicit V4L2 encoder device (e.g. "/dev/video11" on Raspberry Pi)
```
The option is evaluated when an Android Auto session starts, so a change applies on the next connection. While enabled, every frame of the main display
goes through the decode/render/encode pipeline (even with empty text), and `VIDEO_FPS_60` is capped to 30 (see `cap_video_fps_to_30`).

On supported boards like **Raspberry Pi 3/4/Zero 2 W** (excluding Raspberry Pi 5) with h264 hw acceleration, setting `overlay_hw_accel = "auto"` offloads H.264 decoding and encoding to the hardware VideoCore VPU (`/dev/video10` and `/dev/video11`), dropping CPU usage by ~85%, significantly lowering latency and keeping temperatures 15-25°C cooler inside enclosed vehicle cabins. If hardware devices are unavailable or fail to open, it automatically falls back to software.

On the **Milk-V Duo S** (Sophgo SG2000/SG2002) the hardware H.264 codec is not a V4L2 device: it is reached through the vendor `cvi_mpi` libraries (`libsys`, `libvenc`, `libvdec`). Use `overlay_hw_accel = "cvi"` (or `"auto"`, which tries V4L2 first and then CVI) with a binary built with the `cvi` cargo feature: `CVI_MPI_INC=<cvi_mpi headers> CVI_MPI_LIB=<target libs> cargo build --release --features cvi` (for musl targets also `RUSTFLAGS="-C target-feature=-crt-static"`, the libraries are shared). The target needs the `cvi_vc_driver` kernel modules (`/dev/cvi_vc_enc0`, `/dev/cvi_vc_dec0`), the VPU firmware in `/usr/share/fw_vcodec` and `libatomic`; the Buildroot image for `milkv-duos` provides all of it. Without the feature, or if the devices are missing, aa-proxy-rs falls back to software. Optional tuning through environment variables: `AA_PROXY_CVI_MAX_W`/`AA_PROXY_CVI_MAX_H` (largest video, default 1920x1088), `AA_PROXY_CVI_VB_BLOCKS` (default 12), `AA_PROXY_CVI_BITRATE_KBPS` (CBR mode only, default 4000), `AA_PROXY_CVI_DISPLAY_FRAMES` (decoder display queue, default 0 = no hold-back; every held frame is an access unit the car never ACKs), `AA_PROXY_CVI_PROFILE` (0 baseline, default), `AA_PROXY_CVI_RC` (`cbr` = constant bitrate; default is fixed QP, which keeps static UI sharp), `AA_PROXY_CVI_QP` (fixed QP, default from `h264_encoder_qp`). The encoder SPS/PPS are adapted for strict car head units (CAVLC, Constrained Baseline, zero-latency VUI).

**Raspberry Pi: enabling hardware acceleration.** The official images for the Raspberry Pi 3, 4 and Zero 2 W already contain the `bcm2835-codec` driver (a kernel module, loaded automatically at boot), so there is nothing to build or install. The only thing you have to change yourself is the amount of memory reserved for the GPU/VPU. It is **not** raised in the images by default, because this memory is taken away from Linux (the Zero 2 W has only 512 MB of RAM in total), so do it consciously and only if you want to use the hardware codec:

1. Edit `/uboot/config.txt` (the boot partition is mounted read-write there; you can also edit `config.txt` on the first, FAT partition of the SD card on a PC) and add the following lines at the **very end** of the file:
   ```
   [all]
   gpu_mem=128
   gpu_mem_512=128
   gpu_mem_1024=128
   ```
   The `[all]` line is needed because the file ends with a model-specific section. `gpu_mem_512` / `gpu_mem_1024` are set explicitly, because the images already define them and they take precedence over a plain `gpu_mem` on boards with 512 MB / 1 GB of RAM.
2. Reboot and check that the codec devices exist (usually `/dev/video10` is the decoder and `/dev/video11` the encoder): `ls -l /dev/video10 /dev/video11`
3. Set `overlay_hw_accel = "auto"` in `config.toml`. The log line `V4L2 M2M hardware acceleration enabled` confirms that the hardware codecs are used; otherwise the software pipeline is. (With the overlay off and only a [screen output](#hardware-decoding-for-the-screens) in use, look for `initialized V4L2 M2M hardware decoder` instead.)

The Raspberry Pi Zero W and Raspberry Pi 5 images do not include the codec driver.

The V4L2 hardware encoder is controlled by its bitrate (4 Mbps by default) and does not use `h264_encoder_qp` (the CVI encoder uses a fixed QP taken from `h264_encoder_qp`, see above); a single slow hardware frame is dropped, and the software codec takes over only after repeated or fatal hardware errors.

The content and look are controlled live by a JSON file (an [example with all keys and defaults](examples/overlay.json)).
It is re-read at most every `poll_interval_ms`, so any change, including setting `"text"` to `""`, is applied on the next video frame without reconnecting.
All keys are optional; a missing file or key falls back to the defaults. A file that does not start with `{` is treated as plain text to display.
Feed it from any script or program, for example:
```sh
# write to a temporary file and rename it, so the overlay never reads a half-written file
printf '{"text": "TEMP: %s C\\r\\nLOAD: %s"}' "$(( $(cat /sys/class/thermal/thermal_zone0/temp) / 1000 ))" "$(cut -d' ' -f1 /proc/loadavg)" \
  > /dev/shm/overlay.json.tmp && mv /dev/shm/overlay.json.tmp /dev/shm/overlay.json
```
Note: an incomplete or invalid JSON is not an error, but the overlay then falls back to the defaults with no text until the next valid read, hence the atomic write above.

| Key | Default | Description |
|---|---|---|
| `text` | `""` | Text to show; `\r\n`, `\n` and `\r` start a new line. Empty/`null`/missing shows nothing. May contain [HTML styling](#ttf-fonts-and-html-styling). With the built-in font, characters outside ASCII are shown as `?` (except `°`, `ñ` and basic Latin accents) |
| `font_path` | `""` | Path to a `.ttf` font; when set it takes precedence over `overlay_font_path` from `config.toml` |
| `poll_interval_ms` | `250` | Minimum interval between reads of the file (min. 20) |
| `anchor_horizontal` | `"right"` | Horizontal position of the box: `"left"`, `"center"` or `"right"` |
| `anchor_vertical` | `"bottom"` | Vertical position of the box: `"top"`, `"center"` or `"bottom"` |
| `offset_x_px`, `offset_y_px` | `100`, `9` | Distance of the box from the anchored edge (left/right and top/bottom respectively); ignored on an axis anchored to `"center"`. The box is always kept inside the video |
| `box_margin_right_px`, `box_margin_bottom_px` | `100`, `9` | Legacy names of `offset_x_px`/`offset_y_px`, still honored when the new keys are absent (with the default bottom-right anchor this keeps existing configs unchanged) |
| `box_padding_x_px`, `box_padding_y_px` | `12`, `9` | Padding between box border and text |
| `box_border_px` | `0` | Border thickness (`0` = none) |
| `box_opacity_percent` | `0` | Box background opacity (`0` = floating text with shadow only, `100` = solid) |
| `box_bg_rgb`, `box_border_rgb` | `[16,22,32]`, `[0,200,255]` | Box background and border color |
| `text_rgb`, `text_shadow_rgb` | `[245,250,255]`, `[0,0,0]` | Text and drop-shadow color |
| `text_scale` | `2` | Built-in font: integer scale of the 8x8 glyphs (`2` = 16x16 px, max. 32). TTF font: font size, where `1`-`4` are presets for 12/24/36/48 px (default `2` = 24 px) and larger values are the size in pixels (max. 200) |
| `line_spacing_px`, `char_spacing_px` | `6`, `1` | Extra spacing between lines/characters |
| `max_display_lines`, `max_line_chars` | `14`, `42` | Truncation limits |
| `h264_encoder_qp` | `26` | Fixed quantizer (0-51); lower = better quality and higher bitrate |
| `h264_encoder_gop` | `600` | Keyframe interval in frames (extra IDRs are still produced on demand) |
| `h264_encoder_profile` | `"baseline"` | V4L2 hardware encoder only: `"baseline"`, `"main"` or `"high"`, see [below](#tuning-the-v4l2-hardware-encoder) |
| `h264_encoder_bitrate_kbps` | `4000` | V4L2 hardware encoder only: target bitrate (500-25000) |
| `h264_encoder_min_qp`, `h264_encoder_max_qp` | `null` | V4L2 hardware encoder only: QP range of the rate control (0-51); `null` keeps the default of the driver (20 and 51 on the Raspberry Pi) |
| `only_main_display` | `true` | Apply only to the main display; `false` shows this overlay also on the cluster/auxiliary displays that have no [overlay file of their own](#overlay-on-cluster-and-auxiliary-displays) |
| `cap_video_fps_to_30` | `true` | Cap `VIDEO_FPS_60` to 30 in the `ServiceDiscoveryResponse` while the overlay is enabled |

#### Direct output to the screens of a Raspberry Pi (HDMI, DSI)

aa-proxy-rs can show the Android Auto video of the main or an injected display on the screens
connected to the Raspberry Pi, without a desktop (X11 or Wayland): the decoded frames go directly to
the kernel (DRM/KMS). The head unit still gets the original video. It needs `mitm`. The video is decoded
on the CPU by default, see [below](#hardware-decoding-for-the-screens) how to use the hardware decoder.

Add the screens as *Physical outputs* on the *Display Injection* page of the web interface, or as
`outputs` in the `inject_displays_file` (`inject-displays.toml`). They don't depend on the switch
which enables Display Injection:

```toml
[[outputs]]
id = "hdmi-1"            # any unique name
enabled = true           # default: false
device = "/dev/dri/card0"
connector = "HDMI-A-1"   # as in /sys/class/drm; the first connected one if empty
display = "main"         # main, cluster, aux or the id of an injected display
rotation = 0             # clockwise: 0, 90, 180 or 270 degrees
scaling = true           # scale the image to the whole screen
crop_enabled = false
crop_mode = "percent"    # percent or pixel, unit of the values below
crop_x = 0
crop_y = 0
crop_w = 0               # 0 = up to the edge of the frame
crop_h = 0

[[outputs]]
id = "dsi-1"
enabled = true
connector = "DSI-1"
display = "auxiliary-1"
touch_enabled = true     # default: false
touch_device = "/dev/input/event2"
touch_rotation = 0       # clockwise: 0, 90, 180 or 270 degrees
```

The display driver is off in the Raspberry Pi images, so aa-proxy-rs adds the `vc4-kms-v3d` overlay to
`/uboot/config.txt` when any output is enabled (and removes it when there is none). You have to
**reboot the device** to apply this; the web interface tells you when it is needed. If you edit
`inject-displays.toml` yourself, `config.txt` is updated at the next start of aa-proxy-rs. Only the
lines between `# BEGIN aa-proxy hdmi` and `# END aa-proxy hdmi` are managed. If you load the
overlay yourself elsewhere in the file, aa-proxy-rs leaves it alone. This needs a system image with
the HDMI driver; updating an older one is enough, the SD card does not have to be flashed again.
Other changes of the outputs apply after the next Android Auto reconnect.

If no screen is connected, the error is logged and Android Auto works as usual. The crop is taken
from the decoded frame, before the rotation and scaling. With all four crop values set to 0, the
margins of the display are removed and the rest is center-cropped to the aspect ratio of the screen.
Without scaling the image is centered on the screen: a smaller one is surrounded by black, a larger
one is clipped on the edges, and a warning is logged when the sizes differ.

With `touch_enabled` the touches of the given evdev touchscreen are sent to the display shown on that
output. It has to be an injected display with both `input_source` and `input_touchscreen` enabled.
`touch_rotation` turns the coordinates of the touchscreen into the orientation of the video. It does
not follow `rotation`, because some touchscreens rotate their coordinates themselves. The crop and
scaling of the output are taken into account. Only one finger is supported. Android Auto decides what
a touch does: Google Maps on an auxiliary display, for example, ignores map gestures.

##### Hardware decoding for the screens
The outputs use the same H.264 decoder setting as the video overlay, but the overlay itself can stay off
(`overlay_enabled = false`). The default is the software decoder. To use the hardware one on a
**Raspberry Pi 3, 4 or Zero 2 W**:

1. Raise the GPU memory to 128 MB in `/uboot/config.txt` and reboot, as described in *Raspberry Pi:
   enabling hardware acceleration* in the [Video overlay](#video-overlay) section. Enabling an output
   does not do this for you. It takes 64 MB more from Linux than the default of the images.
2. Set `overlay_hw_accel` to `auto` in the web interface (or in `config.toml`) and reconnect Android Auto.
3. Look for `initialized V4L2 M2M hardware decoder /dev/video10` in the log. Without this line the video is
   decoded on the CPU. The screen shows the picture in both cases, so it does not tell you which decoder
   is used.

The Raspberry Pi Zero W and Raspberry Pi 5 always decode on the CPU: their images do not include the codec
driver, and the Raspberry Pi 5 has no hardware H.264 decoder at all.

Only the decoding is done in hardware. Scaling, rotation, cropping and the color conversion always run on
the CPU, and their cost grows with the resolution of the screen. When the CPU cannot keep up, the screen
skips frames; this is most likely with a Full HD screen on the slower boards.

#### Tuning the V4L2 hardware encoder
The defaults are the safest choice for car head units. If the picture gets blurry in motion (e.g. a scrolling map), you can experiment with these keys:
```json
"h264_encoder_bitrate_kbps": 10000,
"h264_encoder_min_qp": 18,
"h264_encoder_max_qp": 30,
"h264_encoder_profile": "high"
```
* Start with the bitrate. A lower `h264_encoder_max_qp` limits the blur in motion, but the bitrate can then exceed the configured one; a lower `h264_encoder_min_qp` makes a static picture sharper. With both set to the same value the quality is constant and the bitrate setting has no effect.
* `"main"` and `"high"` compress better, but Android Auto negotiates the Baseline profile and **some head units reject anything else**: the video freezes or the session ends. The Desktop Head Unit is more tolerant than many cars, so test it in the car. If it does not work, set `"baseline"` again and reconnect.

A change restarts the encoder with a new keyframe, without reconnecting. The log line `v4l2_m2m: encoder ... initialized` shows the values in use.

#### Overlay on cluster and auxiliary displays
By default the overlay is drawn only on the main display. A cluster or auxiliary display, injected with
Display Injection or the head unit's own, can get **its own overlay** from a separate file next to the main one
(same directory as `overlay_text_path`), named `overlay_<id>.json`:

| Display | `<id>` | Example file (default directory) |
|---|---|---|
| injected with Display Injection | the display's id from Display Injection | `/dev/shm/overlay_cluster-1.json`, `/dev/shm/overlay_auxiliary-1.json` |
| the head unit's own cluster/auxiliary display | `hu-cluster-<display_id>` / `hu-auxiliary-<display_id>` | `/dev/shm/overlay_hu-cluster-1.json` |

The file has the same format and keys as the main one (its own text, position, colors, font, ...) and is
re-read live in the same way. `overlay_enabled` applies to all displays. The log shows which file every
display uses (`overlay: registered video channel ... from <file>`), which also tells the ids of the head unit's
own displays.

Whether a display gets its own overlay is decided when an Android Auto session starts, because every display
with an overlay has its video re-encoded: **the file has to exist when the phone connects**, and creating or
removing it applies on the next connection (its content can change at any time, `"text": ""` hides the
overlay). A display without its own file behaves as before: no overlay, or the main overlay when
`only_main_display` is `false` in the main file. Every additional display with an overlay needs its own
decode/encode pipeline, so check the CPU load, especially with the software codec.

The Overlay Editor page of the web interface has a Display selector to edit (and create or remove) these files.
The same is available through `GET`/`PUT`/`DELETE /overlay?display=<id>`; `GET /overlay/displays` lists the
displays.

#### Live data templates
`"text"` may contain `{{name}}` placeholders that `aa-proxy-rs` replaces with live data on every poll, e.g.
`{"text": "SoC: {{battery_level_percentage:0}}%\r\n{{speed_kmh:0}} km/h"}`.

Syntax: `{{name}}`, `{{name:N}}` (N = 0-6 decimals) and `{{name | fallback}}` (shown when the value is not available; without it an empty string is used). A malformed placeholder is left as is.
Data is collected only while the overlay is enabled, and a file without `{{` is not processed at all.

| Name | Source | Unit |
|---|---|---|
| `battery_level_percentage` (derived from Wh values if not sent), `battery_level_wh`, `battery_capacity_wh`, `reference_air_density`, `external_temp_celsius` | `POST /battery` and head unit fuel data | %, Wh, Wh, kg/m³, °C |
| `speed_kmh`, `speed_mph`, `speed_ms` | vehicle speed (unavailable if older than 5 s) | |
| `odometer_km`, `trip_km` | odometer | km |
| `tire_pressure_{fl,fr,rl,rr}_{kpa,bar,psi}` | TPMS | |
| `range_km` | EV range estimate (`vehicle_energy_forecast`) | km |
| `time`, `time_sec`, `date` | device local time | `HH:MM`, `HH:MM:SS`, `YYYY-MM-DD` |
| `ws.<topic>` or `ws.<topic>.<json.path>` | latest payload of **any** websocket topic (companion app, scripts, `POST /raw-topic-data`); JSON objects/arrays are addressed by key/index, e.g. `{{ws.engine.coolant.0}}` | as sent |

Text values from `ws.*` are HTML-escaped, so external data cannot inject styling. At most 64 distinct topics are remembered, payloads over 4 KiB are ignored and the expanded text is capped at 8 KiB.

#### TTF fonts and HTML styling
By default the text is drawn with the built-in 8x8 bitmap font (ASCII only). Set `overlay_font_path` in `config.toml` (or `"font_path"` in the JSON file,
which takes precedence) to a TrueType (`.ttf`) file to get anti-aliased, proportional text with every character the font contains (e.g. Polish letters).
A missing, empty or unparsable file silently falls back to the built-in font, and a changed file is picked up again without a restart.

A font that matches the Android Auto look is [Google Sans](https://github.com/googlefonts/googlesans), published under the SIL Open Font License.
It is not bundled with aa-proxy-rs: download the Regular `.ttf` and point `overlay_font_path` to it (e.g. `/etc/aa-proxy-rs/GoogleSans-Regular.ttf`).
Keep in mind that a font with thousands of glyphs needs a noticeable amount of RAM once loaded (about 45 MB for Google Sans) and that rendering
a lot of TTF text costs more CPU than the built-in font, so on small boards prefer a lighter font and a few short lines.

The `text` may contain a small subset of HTML (with the built-in font the tags are simply removed):

| Markup | Effect |
|---|---|
| `<b>`, `<strong>`, `<i>`, `<em>`, `<u>` | bold, italic, underline (bold and italic are synthesized, a regular font file is enough) |
| `<font color="...">`, `<span style="color: ...">` | text color |
| `<span style="background-color: ...">` (or `background`), `<mark>` | background highlight (`<mark>` is yellow by default) |
| `<span style="font-weight: bold; font-style: italic; text-decoration: underline; font-size: 18px">` | the same effects via CSS (`font-size` 6-120 px) |
| `<br>`, `</p>`, `</div>` | new line (in addition to `\n` and `\r\n`) |
| `&nbsp;` `&lt;` `&gt;` `&amp;` `&quot;` `&#39;` `&apos;` `&deg;` | entities |

Colors can be `#rgb`, `#rrggbb`, `rgb(r, g, b)` or a common name (`red`, `green`, `lime`, `blue`, `yellow`, `cyan`, `orange`, `gray`, ...; the basic names
are bright variants chosen for readability on video). Unknown tags are ignored and `max_line_chars` counts only visible characters.
Single quotes avoid escaping inside the JSON string:
```json
{"text_scale": 24, "text": "<b>RPM:</b> <font color='#00ff00'>2450</font><br><i>Coolant:</i> <font color='#ff3300'>92&deg;C</font>"}
```

## Live GPS location (WebSocket)
In MITM mode the head unit sends its GPS position to the phone in the Android Auto sensor channel. With `collect_location = true` aa-proxy-rs
captures it from the stream (the real values, before any `video_in_motion` spoofing) and pushes it live to WebSocket clients.
The head unit has to expose a location sensor, otherwise there is nothing to publish.

Connect to `ws://<aa-proxy-ip>/ws/location` - no subscribe message is needed, every text frame is one JSON sample (usually about 1 per second):
```json
{"lat": 52.2297, "lon": 21.0122, "accuracy_m": 5.0, "altitude_m": 110.5, "speed_mps": 13.9, "bearing_deg": 270.0, "ts_ms": 1761200000000}
```
`accuracy_m`, `altitude_m`, `speed_mps` and `bearing_deg` are `null` when the head unit does not send them; `ts_ms` is the proxy time (Unix epoch, ms).
The same samples are also available as the `location` topic on the general `/ws` endpoint (send `{"type":"subscribe","topic":"location"}`),
and as `{{ws.location.lat}}`-style overlay placeholders.

Quick test: `websocat ws://<aa-proxy-ip>/ws/location`

## Google Maps EV routing
Google introduced EV routing features at [CES24](https://blog.google/products/android/android-auto-new-features-ces24/).
The first cars to support this via Android Auto are the Ford Mustang Mach-E and F-150 Lightning.

This clip shows how it works in the car:<br>
[![This is a clip how it works in the car](https://img.youtube.com/vi/M1qf9Psu6g8/hqdefault.jpg)](https://www.youtube.com/embed/M1qf9Psu6g8)

The idea of using this feature with other cars started here: https://github.com/manio/aa-proxy-rs/issues/19 in February 2025.
After a long journey searching for someone with the knowledge and hardware that could help us obtain the logs, we finally, at the end of June 2025,
thanks to [@SquidBytes](https://github.com/SquidBytes), got the sample data to analyze.

Thanks to many hours of work by [@Deadknight](https://github.com/Deadknight) and [@gamelaster](https://github.com/gamelaster), we were finally
able to make some use of that data.
Unfortunately, the work is still in progress, but I am currently at a stage where, by customizing some parameters, I can provide real-time battery
level data to `aa-proxy-rs`, and overall it makes correct estimates for my car.

`aa-proxy-rs` has an embedded REST server for obtaining battery data from any source (I am using a slightly modified version of the
[canze-rs](https://github.com/manio/canze-rs) app for this purpose).
It reads the data on the same Raspberry Pi (connecting wirelessly to the Bluetooth OBD dongle).

`aa-proxy-rs` can be configured to execute a specific data collection script when Android Auto starts and needs the battery level data, and also when it stops.
The script can be configured in `config.toml` and is executed with the arguments `start` and `stop` accordingly.

Thanks to the power of open source, even older EVs can now enjoy modern features and a much better navigation experience!

## Day/night map theme (experimental)

Android Auto switches the map between the light and the dark theme from the head unit's night mode
sensor, which many cars without automatic headlights don't have: the map then stays light. With
`night_mode`, aa-proxy-rs provides that sensor itself (MITM mode only):

```toml
night_mode = "auto"                 # off (default) | auto | day | night
night_mode_location = "52.23,21.01" # latitude,longitude for "auto"; empty: the head unit's GPS
```

`auto` makes the map dark between sunset and sunrise, computed from `night_mode_location` (or the
position the head unit reports, if it has GPS) and the current time, so the device needs the right
time. The head unit's position is saved (rounded to about 1 km) in
`/data/aa-proxy-rs/night-mode-location` and used after a restart until the head unit reports it
again, so the theme is right from the start. `day` and `night` force one theme. If the head unit
has its own night mode sensor, these settings override it. To check whether the head unit's own sensor
works, set `night_mode = "off"`: its values are then passed to the phone, and every change is
logged as `head unit's own sensor reports NIGHT_MODE: day/night`. Changes apply after an Android Auto
reconnect.

Raspberry Pi boards have no real-time clock: after power-up the time is wrong until the Companion
app sets it, so `auto` waits for it. To have the right time from the start, connect an I2C RTC
module (e.g. DS3231: 3V3, GND, SDA = GPIO2, SCL = GPIO3) and add `dtoverlay=i2c-rtc,ds3231` (or
`pcf8523`, `pcf85063`, ...) to `config.txt` on the boot partition. The system time is then set
from the RTC at boot, and every time it is set (Companion app, web interface) it is also saved to
the RTC. The module needs a backup battery; see https://aa-proxy.github.io/docs/rtc for the wiring,
checks and troubleshooting.

The Radxa ZERO 3W image supports a DS3231 module without any configuration: connect it to the
40-pin header like on a Raspberry Pi (VCC = pin 1 (3V3), SDA = pin 3, SCL = pin 5, GND = pin 9,
so modules made for the Pi plug on directly) and the kernel sets the system time from it at boot.
Other RTC chips are not supported there.

## Troubleshooting
Sometimes deleting the system Bluetooth cache at /var/lib/bluetooth and restarting bluetoothd fixes persistent issues with device connectivity.
Consider also using "Forget" of bluetooth device in the Android phone.

By default, the application logs to the file:
`/var/log/aa-proxy-rs.log`

This log can be useful for troubleshooting and diagnosing issues.

You can easily download the log file via the [embedded web interface](#embedded-web-interface).
The log archive also contains `aa-proxy-console.txt`, the recent lines kept in
RAM, see [Console logs](#console-logs).

### The phone takes long to join the Wi-Fi
While the phone is still connected to another Wi-Fi network (e.g. at home), its search for the
hotspot can take 7 seconds or more, and Android Auto repeats it when it runs out of time. With
`wifi_static_ap = true` aa-proxy-rs tells the phone that the hotspot keeps its name, password and
MAC address. Android Auto then remembers the hotspot and its channel, and looks only there from the
second connection on.

The option is experimental, off by default and applied when aa-proxy-rs starts. Leave it off on a
board whose Wi-Fi MAC address changes between boots. Measured on a Raspberry Pi Zero 2 W with a
Galaxy Z Fold 6 on its home Wi-Fi: joining took 8-19 s before, and 1-6 s
in six of seven connections after (12 s in the other one).

### Settings for specific head units
Some head units need a few options changed. The
[Head unit notes](https://aa-proxy.github.io/docs/head-units) in the documentation describe them,
with the log messages to look for and the values that worked, e.g. for:
- head units that ask the driver first, like the Ford SYNC 3 (longer USB waits),
- incoming calls on the Ford SYNC 3 where the caller hears nothing (`bt_hfp_guard`),
- Android Automotive cars like Volvo, which do not start Android Auto by themselves, and the Honda
  CR-V 2019 (presenting the phone's USB identity with the `usb_gadget_*` options),
- head units that are slow to start Android Auto, like the VW ID. Buzz (MIB3), where the phone gives
  up waiting (`early_version_exchange` and the `early_md_*` options),
- older head units that need `tls_backend = "openssl"` in MITM mode.

The USB gadget options, including `usb_gadget_write_transfer_bytes` for larger USB transfers, are
described in the [configuration options](https://aa-proxy.github.io/docs/config-options#usb-gadget-options).

## Connecting to Desktop Head Unit (DHU)

You can test and use **aa-proxy-rs** with Google's **Desktop Head Unit (DHU)** in two ways:

#### 1. Using a physical Raspberry Pi

This method allows you to test with actual hardware and `aa-proxy-rs` running directly on the device. The flow then looks like this:

**[📱 Android Phone] ⇄ [📶 BT+WiFi] ⇄ [📟 RPi with aa-proxy-rs] ⇄ [🔌 USB] ⇄ [🖥️ PC with DHU]**

Steps:

- Connect the Raspberry Pi to your PC or laptop running Linux or macOS (depending on where DHU is installed)
- Pair your Android phone with the Raspberry Pi over Bluetooth
- After pairing and connection, you should see a USB device appear on your host system. Use `dmesg` to confirm:
```
[Mon Aug 25 15:24:43 2025] usb 3-1: new high-speed USB device number 84 using xhci_hcd
[Mon Aug 25 15:24:43 2025] usb 3-1: New USB device found, idVendor=18d1, idProduct=2d00, bcdDevice= 6.12
[Mon Aug 25 15:24:43 2025] usb 3-1: New USB device strings: Mfr=1, Product=2, SerialNumber=3
[Mon Aug 25 15:24:43 2025] usb 3-1: Product: aa-proxy-rs (Raspberry Pi Zero 2 W Rev 1.0)
[Mon Aug 25 15:24:43 2025] usb 3-1: Manufacturer: aa-proxy
[Mon Aug 25 15:24:43 2025] usb 3-1: SerialNumber: 00000000a3f7d2c9
```

- Then launch DHU with:  
`desktop-head-unit --usb=00000000a3f7d2c9`
- If you have problems, try to disable `legacy` mode

#### 2. Without Raspberry Pi (host-only testing)

If you want to run the `aa-proxy-rs` application itself for development or functional testing — without using a physical Raspberry Pi — you can build and run it **natively** on the same platform where DHU is running (Linux/macOS).

In this setup, we recommend using the `wired` option in the config, which enables a USB-based connection between your phone and host machine. The flow then looks like this:

**[📱 Android Phone] ⇄ [🔌 USB] ⇄ [💻 PC with aa-proxy-rs] ⇄ [🖥️ DHU]**

To make this work, follow these steps:

1. In the `aa-proxy-rs` configuration:
   - Enable the `dhu` option
   - Enable the `wired` option and provide your phone's **VID:PID** (vendor ID and product ID)
2. Compile and launch `aa-proxy-rs` on your host
3. Connect your Android phone via USB  
   *(Note: you may need to unlock the screen after connecting)*
4. `aa-proxy-rs` should detect and connect to the phone, then wait for DHU to connect
5. Launch DHU **without any arguments**: `desktop-head-unit`

## History and Motivation
There are many commercial solutions available for wireless Android Auto, such as AAWireless or Motorola MA1. I even bought a
clone from AliExpress — but unfortunately, it didn’t work in my car (I ended up giving it to a friend who had a compatible vehicle).

Thanks to [Nicnl](https://www.reddit.com/user/Nicnl/) on Reddit, who commented under [this post](https://www.reddit.com/r/RenaultZoe/comments/1c5eg2g/working_wireless_aa_for_rlink1_based_zoe/),
I discovered a great open-source project based on Raspberry Pi hardware:
[**WirelessAndroidAutoDongle**](https://github.com/nisargjhaveri/WirelessAndroidAutoDongle) by [Nisarg Jhaveri](https://github.com/nisargjhaveri).

The author did some excellent research and created a working DIY solution — and most importantly, he shared it openly with the community.
That’s something I truly admire and appreciate!

Because the project is open source, I was even able to run additional LoRa hardware on the same Raspberry Pi for a completely different purpose.

The original project uses a daemon called `aawgd`, which handles proxying data between the phone and the USB-connected head unit.
Unfortunately (or fortunately!), the original implementation wasn’t always reliable in my case — I experienced crashes, failed reconnections,
and the need to restart the service manually.

After submitting [this pull request](https://github.com/nisargjhaveri/WirelessAndroidAutoDongle/pull/196), I decided to create a Rust-based
alternative to `aawgd`. That’s how this project started — by reimplementing the C++ code into a new, standalone application written in Rust.

## Coding
From the beginning, I aimed to simplify parts of the original code wherever possible.
This project also became a great opportunity (and a lot of fun!) to dive deeper into how the system was designed and how everything works under the hood.

One of the biggest challenges I faced was implementing reliable bidirectional I/O forwarding.
Since the entire application is asynchronous and uses [Tokio](https://tokio.rs/), my first instinct was to use [`copy_bidirectional`](https://docs.rs/tokio/latest/tokio/io/fn.copy_bidirectional.html).
However, this approach didn’t work as expected — likely due to how the USB socket for the `usb-gadget` kernel module interacts with polling/epoll mechanisms.

I also experimented with running separate read/write operations inside Tokio tasks, but ultimately found a better solution:
using the modern [io_uring](https://kernel.dk/io_uring.pdf) interface via the [`tokio_uring`](https://github.com/tokio-rs/tokio-uring) library.

This approach turned out to be both highly efficient and completely stable — solving the problem in a clean and performant way.

## Limitations
- The project depends on the kernel-level [io_uring](https://kernel.dk/io_uring.pdf) API for its core data transfer functionality.
  As a result, **Linux kernel version 5.10 or newer is required**.

- Please note: I work on this project in my free time as a hobby.
  While I do my best to respond and fix issues, I can't always guarantee quick replies or provide ETAs for requested features.

## How it works (technical)
The connection process is quite complex and involves several carefully timed steps to establish a stable link between the phone and the car head unit. Below is an overview of what the app does from start to finish:

- **USB:** Disable all existing USB gadgets.
- **USB:** Register for uevents to monitor USB state changes.
- Start a local TCP server.
- **Bluetooth:** Power up the Bluetooth adapter and make it discoverable and pairable.
- **Bluetooth:** Register two profiles:
  - One for Android Auto,
  - One for a fake headset (to trick the phone into recognizing a wireless Android Auto head unit).
- When a phone connects to the Android Auto profile, the app sends two frames with specific Google protocol data:
  - `WifiStartRequest`: includes the IP address and port of the TCP server the phone should connect to.
  - `WifiInfoResponse`: contains the Access Point information for the Wi-Fi connection.
- After receiving a successful response, the tool disables Bluetooth.
- The phone connects to the car’s Bluetooth (e.g., for phone calls).
- Simultaneously, the phone connects via Wi-Fi to our TCP server on the specified port.
- **USB:** Switch USB gadgets to “default” followed by “accessory” mode to enable proper USB data transmission to the car head unit (fooling the car into thinking the phone is connected via USB).
- **Final stage:** Bidirectional forwarding of data between the TCP client (phone) and USB port (car).

The USB side is the active initiator of data transmission, starting with sending a 10-byte first frame. Because of this, timing is critical:
- If the USB dongle connection starts too early (before the phone is connected), the transmission begins but the TCP socket isn’t ready yet.
- Conversely, if the phone starts too early and the USB connection is not ready, data cannot be sent to the phone, causing Android Auto to close or timeout the connection.

Proper synchronization between these steps ensures a stable and reliable connection.

## Demo
[![asciicast](https://asciinema.org/a/686949.svg)](https://asciinema.org/a/686949)

## Manual configuration
Default startup config file is `/etc/aa-proxy-rs/config.toml`.

Configuration options are documented in comments, but these needs some more attention:<br>
- `legacy`<br>
Original `aawgd` is using two USB gadgets: **default** and **accessory**. When connecting to car headunit, it switches first to **default** then to **accessory**.
During my development I found out that my car headunit doesn't need this switching. It is working fine connecting directly to **accessory** gadget.
Moreover with this approach it is much faster and doesn't need to wait for USB events in dedicated _UEvent_ thread. As the result I decided to leave the old (legacy)
code under this switch for compatibility with some headunits.<br>
In short: if you have problems with USB connection try to enable the legacy mode.

- `connect`<br>
By default without this option the aa-proxy-rs is starting but it is only visible as a bluetooth dongle, to which you have to connect manually from your phone to
initiate AndroidAuto connection. If I am correct this was called `dongle mode` in `aawgd`.<br>
If you provide `connect` option with default `00:00:00:00:00:00` wildcard address, then the daemon is trying to connect to known (paired?) bluetooth devices (phones) in a loop
(the **bluetoothd** have a cached list of recently connected devices in /var/lib/bluetooth).<br>
If you set this option to specific `MAC_ADDRESS` where MAC_ADDRESS is the MAC of your phone (bluetooth), then the aa-proxy-rs will try to connect only to this specified device
in a loop (ignoring all **bluetoothd** cached devices).<br>
In both cases any other phone paired with aa-proxy-rs can still connect by itself: the first phone which gets through is used.

## Building

If you'd like to build the SD card images yourself, head over to our Buildroot repository:<br>
**https://github.com/aa-proxy/buildroot**

There you’ll find all the necessary tools and instructions to generate custom images tailored to your hardware or specific needs.

aa-proxy-rs has two TLS backends for MITM mode. rustls is always built. OpenSSL comes with the `openssl-backend` cargo feature, which is on by default and is only used with `tls_backend = "openssl"` (legacy head units). To build without OpenSSL, leave that feature out, e.g. `cargo build --release --no-default-features --features wasm-scripting`. Such a binary needs no OpenSSL libraries or development files, and `tls_backend = "openssl"` falls back to rustls with a warning in the log. On a static build with vendored OpenSSL this makes the binary about 3 MB smaller.

## Stand-alone Usage

While the aa-proxy-rs binary is typically used as part of the prebuilt system image, it can also be run manually:

```
Usage: aa-proxy-rs [OPTIONS]

Options:
  -c, --config <CONFIG>         Config file path [default: /etc/aa-proxy-rs/config.toml]
  -g, --generate-system-config  Generate system config and exit
  -h, --help                    Print help
  -V, --version                 Print version
```

> [!WARNING]
> Kernel Requirements for Stand-alone Usage
>
> If you plan to run **aa-proxy-rs** on your own system (outside of the provided system images), be aware that additional **custom kernel modules** are required for full functionality. These modules are not upstreamed and must be built separately.

You can find the necessary patches here:  
👉 **[https://github.com/aa-proxy/buildroot/tree/main/external/patches/linux](https://github.com/aa-proxy/buildroot/tree/main/external/patches/linux)**

Please keep this in mind when creating your own custom solution with `aa-proxy-rs`.

To achieve full functionality similar to the official Buildroot-based images, make sure the following kernel options are enabled as well:
- CONFIG_USB_CONFIGFS_UEVENT
- CONFIG_USB_CONFIGFS_F_ACC
- CONFIG_BT_RFCOMM
- CONFIG_BT_RFCOMM_TTY

## Developer Setup
To ensure a consistent development environment, this project includes a setup script that configures Git hooks and other local tooling.  
Run the following script after cloning the repository:
`./setup-dev.sh`

This will configure Git to use repository-managed hooks.

### Why this is needed
Git hooks are not shared automatically between developers. Without this setup, local hooks (such as formatting checks) will not run.

This script ensures that everyone working on the project uses the same development rules (e.g. `cargo fmt` checks before commits).  
If you prefer to configure hooks manually, you can run:  
`git config core.hooksPath .githooks`

However, using `setup-dev.sh` is the recommended approach.

### Previewing the web interface
You can work on the embedded web interface on your own computer, without
building an image or running aa-proxy-rs on a device. Run this from the
repository root:

```sh
cargo run --example dashboard-preview
```

and open http://127.0.0.1:8088 in a browser.

The preview is a small web server (`examples/dashboard-preview.rs`) that
renders the dashboard the same way as aa-proxy-rs does, with these
differences:
- The files in `static/` (`index.html`, `styles.css`, the page scripts
  `*.js`, `config.json`, ...) are read on every request, so after you edit
  them you only need to refresh the page. Changes to Rust code (for example
  the config page renderer in `src/web.rs`) need a new `cargo run`.
- The configuration starts from `../WebUI/web-dev/config.toml` if that file
  exists, otherwise from the defaults. Saving it only changes the copy in
  memory.
- Nothing is done on the host: restart, reboot, key presses, uploads and all
  other actions only print a `[preview]` line on the console and return
  `OK`. Pages that show data from a running proxy (Overlay Editor, WASM
  Store, SDR UI, SDR Info, Display Injection) therefore show no real data
  and may report errors.

The example uses the aa-proxy-rs library, so the first build needs the same
build dependencies (e.g. OpenSSL development files) as aa-proxy-rs itself.

## Similar/other open source AndroidAuto-related projects
- https://github.com/nisargjhaveri/WirelessAndroidAutoDongle
- https://github.com/nisargjhaveri/AAWirelessGateway
- https://github.com/openDsh/openauto
- https://github.com/qhuyduong/AAGateway
- https://github.com/Demon000/web-auto
- https://github.com/f1xpl/openauto
- https://github.com/gamelaster/opengal_proxy
- https://github.com/tomasz-grobelny/AACS

## Console logs

The **Console Logs** page of the dashboard shows the most recent log lines,
live, with filtering, follow tail and a text download. The lines are kept in
a bounded buffer in RAM (`log_buffer_kib`, 1024 KiB by default, and
`log_buffer_entries`, 2000 by default); the oldest lines are dropped first.
The same history is available as `GET /logs?after=<seq>&limit=<n>` (polling),
`GET /logs/stream` (server-sent events) and `GET /logs/export` (text).

`log_ram_only` (off by default) stops writing the `logfile` and the panic
reports in `crash_dir`, so nothing is written to storage by the application;
the RAM history and the console remain. `log_console_enabled` (on by default)
controls the output to stdout/stderr. These options apply after a restart of
aa-proxy-rs.

## Upload WASM hooks

With `wasm-scripting` enabled, the dashboard lists hooks in the active
`wasm_hooks_dir`. Use **Upload hook** to add or replace a hook, **Delete** to
remove it, and **Refresh** to read its load state. Changing the configured
directory requires a restart; uploads use the directory the engine watches.

The same actions are available through HTTP:

```sh
curl -X PUT --data-binary @exlap_hook.wasm http://localhost:8080/wasm-hooks/exlap_hook.wasm
curl http://localhost:8080/wasm-hooks
curl -X DELETE http://localhost:8080/wasm-hooks/exlap_hook.wasm
```

`PUT /wasm-hooks/{name}` accepts raw WebAssembly bytes, up to 16 MiB, with a
WebAssembly header. Use a plain `.wasm` file name with ASCII letters, digits, dots,
hyphens or underscores, starting with a letter or digit. Path parts are
refused. The server writes a temporary file and renames it after the upload
is complete. The watcher then loads it. Upload success does not prove load
success: `GET /wasm-hooks` reports `name`, `size`, `loaded` and `error` for
each file. The engine must be running for these routes to accept requests.
Only upload hooks you trust: they execute with the configured hook limits.

### App pairing for WASM hooks

Hooks that register an app service expose **App Pairing** inside their own
**Configuration → WASM: <hook name>** card, alongside the hook's custom
settings. Hooks without an app service keep their existing layout and do
not show pairing controls. The current WIT supports one reverse service
per hook. Reload the dashboard after uploading or replacing a hook.

The pairing field uses the ordinary `string` configuration type. Enter a
long random key there and in the phone controller, then use the normal
configuration **Save** button. Both a 64-character hexadecimal key (e.g. from
`openssl rand -hex 32`, used as the raw 32-byte key) and a text passphrase (up
to 1024 UTF-8 bytes, no control characters) are accepted; a short passphrase
can be guessed, so prefer a generated key. An empty value keeps the current
key; enter `revoke` and save to remove it. Keys are write-only and stored
separately from `wasm-config.toml`, under `/etc/aa-proxy-rs/app-keys/`. The
field is blank after a successful save and on reload. Use a trusted local
admin connection.

The app connects with a mutual HMAC-SHA256 handshake over one of these
transports: the proxy connects to the phone (reverse TCP, port 24120-24151,
during an Android Auto session in MITM mode), the app opens the
`/ws/app-services` WebSocket, or it sends frames to `POST /app-services/frame`
(also usable through the VEC REST bridge). HMAC authenticates the messages, it
does not encrypt them. For DHU lab setups with `aa_server_tcp_addr`, the
reverse connection additionally needs `app_services_direct_tcp_enabled`,
`developer_mode` and `dhu`.

Payloads starting with `ui:` or `@ui/` sent through `/ws` or VEC topic events
are not passed to the hooks: such commands are reserved for the paired app
and reach a hook only through this authenticated channel.

`GET /app-services/registrations` lists the paired hooks with a service (id,
port and topic, no keys), so an app such as AA Proxy Companion can find the
hooks it can talk to.

The same card has **Allow paired configuration editing**
(`app-config-edit-enabled`, off by default). When it is on, the paired app
can read and change the settings declared by this hook (not the global proxy
configuration and not the pairing key).

### WASM hook runtime options

These advanced options in the **WASM HOOKS** section protect the Android Auto
connection from slow or failing hooks. They apply after an Android Auto
reconnect:
- `wasm_script_quarantine_on_error` (off by default): a hook that traps, does
  not get its turn within `wasm_script_lock_wait_ms` or exceeds
  `wasm_script_packet_budget_ms` is skipped until it is reloaded. The other
  hooks and the normal forwarding continue.
- `wasm_script_lock_wait_ms` (0 = wait as long as needed, the old behavior)
  and `wasm_script_packet_budget_ms` (0 = off).
- `wasm_script_skip_video_packets` (off by default): video data packets are
  not passed to hooks.
- `wasm_script_packet_effect_policy`: `legacy` (default, hooks may change,
  drop and inject packets), `same-size` (only a replacement with the same
  channel, flags, message id and length) or `observe-only`.

`GET /wasm-hooks-runtime` reports per hook the call count, latency
percentiles, errors and whether it is quarantined. `GET /wasm-runtime-info`
reports the WIT version and host features, which the WASM Store uses to check
the `min_proxy_version`, `required_features` and WIT fields of a catalog
entry before installing it. `POST /wasm-hooks-upload` uploads a hook in 8 KiB
base64 chunks with a SHA-256 check, for transports with small frames (VEC).

Besides `host`, hooks can import:
- `vehicle-data`: the original service discovery response and a JSON
  snapshot of the sensor and key input data sent by the head unit, before any
  changes by aa-proxy-rs or other hooks,
- `ws-events`: subscribe to telemetry topics (`speed`, `location`,
  `odometer`, `tpms`, `battery`, `vehicle_energy_forecast`, `vehicle.raw`,
  `vehicle.input`); the events are delivered to `ws-script-handler` once, not
  once per dashboard client,
- `app-services`: register a command service for a phone app, see
  [App pairing for WASM hooks](#app-pairing-for-wasm-hooks).

### Automatic PCM audio source

With `wasm_audio_source_auto` (off by default) aa-proxy-rs can start its own
PCM stream on the media audio channel of the head unit, which the hooks fill
with sound (e.g. engine sound generated from the vehicle speed). It plays only
when the phone media is stopped, the head unit has granted media focus and
real speed data is fresh; phone media, navigation, calls and other audio stop
it at once. `wasm_audio_source_request_focus` (off by default) lets it ask the
head unit for media focus after the phone has released it. It cannot be used
together with `bt_sco_media_bridge` or `bt_sco_mic_bridge`. The state is shown
by `GET /audio-source-test`. Changes apply after a reconnect.

## Battery data from a WebSocket topic

`battery` is a reserved input topic. Its payload is a JSON string containing
the same `BatteryData` object accepted by `POST /battery`. A hook can call
`send-ws-event("battery", payload)`. A `/ws` client can send:

```json
{"type":"script_event","topic":"battery","payload":"{\"battery_level_percentage\":75,\"battery_capacity_wh\":50000}"}
```

Or publish the same event through HTTP:

```sh
curl -H 'Content-Type: application/json' -d '{"topic":"battery","payload":"{\"battery_level_percentage\":75}"}' http://localhost:8080/raw-topic-data
```

The process consumes each event once, independent of browser subscriptions
and overlay settings. It uses the same validation and EV model sender as
`POST /battery`: a level in percent (0 through 100) or a level in Wh is
required. Invalid JSON or battery values are refused and logged. NaN and
infinite values are refused on both routes. Because the topic is reserved,
a `script_event` on `battery` is not passed to the `ws-script-handler` of
the loaded hooks. A connected
Android Auto sensor channel is required to send the EV packet. In web-only
mode, the log confirms receipt and reports that no sensor channel exists;
this does not prove delivery to a phone.

## Optional battery runtime telemetry

`POST /battery` and the reserved `battery` topic accept an optional `runtime`
object (see [contract](docs/BATTERY_RUNTIME.md)). The original five battery
fields, mandatory level, packet generation and default `/battery-status`
response are unchanged. `GET /battery-status?includeRuntime=1` returns fresh
runtime-only readings and their receipt ages. This is available to REST, VEC
and WASM callers; it does not modify the VEM or protobuf. Values are in-memory,
expire by field and are cleared when the MITM session ends or starts. No
configuration change or additional reconnect is needed after installing the
new binary; a connected MITM session is required to retain the extension.
