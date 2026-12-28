# AGENTS.md

Notes for AI coding agents (and humans) working on aa-proxy-rs.

## Many platforms: be careful with every change

aa-proxy-rs runs on many different boards (Raspberry Pi models, Milk-V Duo S, Orange Pi,
Carlinkit-style dongles, ...) with different SoCs, kernels, Bluetooth and Wi-Fi chips and their
drivers (e.g. brcmfmac, Realtek, ...), USB gadget controllers and hardware codecs, and it talks to
many different phones and car head units. These behave differently: timings, error codes, what a
driver does with a socket option, how long a connect takes, how a gadget reacts to an unbind.

A change that is small and works well on one setup can break another one. Keep this in mind:

- Do not assume the board, driver or head unit you (or the author of a change) tested on is
  representative. "Tested on X" does not mean it works on Y.
- Prefer changes that keep the existing behavior by default; put new or more aggressive behavior
  (shorter timeouts, different socket options, ...) behind options, with safe limits.
- Treat timeouts, retries and other timing values in Bluetooth, Wi-Fi and USB code as tuned on real
  hardware; do not change them casually.
- In the commit message, say what the change was tested on and what it could affect elsewhere.

## Building and checking

- Default cargo features are `wasm-scripting`, `io-uring` and `openssl-backend`. Check every
  change in these configurations:
  ```sh
  cargo check --tests
  cargo check --no-default-features --features openssl-backend   # like the armv6 builds
  cargo check --no-default-features                              # rustls only, no OpenSSL
  ```
- Code that depends on the IO backend exists twice: `src/io_tokio.rs` and `src/io_uring.rs`, and
  so do the TCP stream types (`tokio::net::TcpStream` and `tokio_uring::net::TcpStream`). Fix
  both backends, and let helpers take a trait (e.g. `impl AsRawFd`) instead of one concrete type.
- OpenSSL is linked from the system (no `vendored` feature), so building with the
  `openssl-backend` feature needs the OpenSSL development files. Code that uses the `openssl`
  crate stays behind `#[cfg(feature = "openssl-backend")]`.
- Before committing: `cargo fmt` (enforced by the pre-commit hook installed by `./setup-dev.sh`)
  and `cargo test --lib`.

## Code style

- Log with the `simplelog` macros (`info!`, `warn!`, ...) and the module's `NAME` prefix, not with
  `log::warn!` directly.
- Do not run blocking or slow operations (FunctionFS ioctls, UDC unbind, ...) on the tokio worker
  threads; use `run_blocking_usb()` or another blocking task.
- Prefer small pure functions for logic that can be unit tested (e.g. `connect_attempt_timeout()`,
  `display_overlay_path()`).
- Tests touching the global state in `src/overlay.rs` must hold `lock_test_state()`.

## Web interface

- `static/index.html` is a template. `src/web.rs` fills its placeholders (`{CONFIG_VALUES}`,
  `{STYLES_CSS}`, `<script>{NAME_JS}</script>`, ...), embedding the files with `include_str!`.
- A new dashboard page needs:
  - `static/<name>.js`, with a `const <NAME>_JS` and a matching `.replace()` in `web.rs`,
  - an entry in the `names` and `panels` maps of `static/dashboard-pages.js`,
  - a navigation button (`.page-tab`) in `index.html`,
  - a `<section id="<page>-page" class="dashboard-page" hidden>` in `index.html`.
- Preview the dashboard without a device: `cargo run --example dashboard-preview`
  (http://127.0.0.1:8088). It inlines `<script>{NAME_JS}</script>` placeholders automatically, but
  all data endpoints are stubs.
- Put external or user-supplied text into the DOM with `textContent` / text nodes, never with
  `innerHTML`.

## Compatibility

- New config options must default to the current behavior (`#[serde(default)]`), be described in
  `static/config.json` and be written by `AppConfig::save()`.
- HTTP APIs used by the Companion app (`/overlay`, `/sdr-ui/*`, `/display-injection`,
  `/service-discovery-response`, ...) may only change in a backward compatible way, e.g. by adding
  fields or optional parameters.
- Hardware-tested code paths (e.g. the 20 s `connect_profile()` timeout with `Disconnect()`, tested
  on Milk-V) may only change behind options whose default keeps the current behavior; clamp such
  options to a safe range. Bluetooth/Wi-Fi timings differ between boards and chips.
- Some settings are decided once per Android Auto session (overlay, SDR changes, injected
  displays). Say in the docs and in the UI that changing them applies after a reconnect.

## Commits

- One logical change per commit. Every commit must build on its own (bisectability).
- Subject `module: short description` (up to ~72 characters), body wrapped at 72 columns,
  explaining why the change is needed.
- Trailers: `Co-Authored-By:` for AI tools, `Reported-By:`, `Closes: #<n>`.
- When applying someone else's pull request, keep the original author and date, use no merge
  commits, split unrelated changes into separate commits, and describe your own fixes with a
  `[manio: ...]` note or in a separate commit.

## Documentation

- Document user-visible features in `README.md`, including the defaults and whether a change
  applies immediately or after an Android Auto reconnect.
- Details about specific head units or cars (required options, values that worked, symptoms, log
  messages to look for) do not belong in `README.md`. Put them in `head-units.md` in the separate
  documentation repository (https://github.com/aa-proxy/docs, published at
  https://aa-proxy.github.io/docs/head-units), with a row in its symptom table. In `README.md` add
  at most one bullet to the "Settings for specific head units" list, which links there.
- When a pull request adds such details to `README.md`, move them to the documentation in a separate
  commit. Publish the documentation first, so that the link from `README.md` works.
