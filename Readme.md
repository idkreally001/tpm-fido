# tpm-fido

tpm-fido is FIDO token implementation for Linux that protects the token keys by using your system's TPM. tpm-fido uses Linux's [uhid](https://github.com/psanford/uhid) facility to emulate a USB HID device so that it is properly detected by browsers.

##  Implementation details

tpm-fido uses the TPM 2.0 API. The overall design is as follows:

On registration tpm-fido generates a new P256 primary key under the Owner hierarchy on the TPM. To ensure that the key is unique per site and registration, tpm-fido generates a random 20 byte seed for each registration. The primary key template is populated with unique values from a sha256 hkdf of the 20 byte random seed and the application parameter provided by the browser.

A signing child key is then generated from that primary key. Newly issued key handles (`TFH2`) carry a 16-byte HMAC tag derived from the TPM at startup so foreign or wrong-RP handles in `allowList`/`excludeList` are rejected in microseconds without a TPM round trip (legacy untagged handles remain supported). On `authenticatorReset` / Factory Reset, a persisted 16-byte random `epoch` mixed into the primary templates is rotated, cryptographically invalidating all previously issued credentials.

On an authentication request, tpm-fido will attempt to load the primary key by initializing the hkdf in the same manner as above. It will then attempt to load the child key from the provided key handle. Any incorrect values or values created by a different TPM will fail to load.

## CTAP 2.1 / passkeys & extensions

tpm-fido implements CTAP 2.1 over the same HID transport: `authenticatorGetInfo`, `authenticatorMakeCredential`, `authenticatorGetAssertion`, `authenticatorGetNextAssertion` (multi-account passkey picker), `authenticatorClientPIN` (PIN/UV Auth Protocol Two with HKDF/random-IV/32-byte HMAC + Protocol One, scoped `pinUvAuthToken` permissions/RP binding/TTL), `authenticatorCredentialManagement`, `authenticatorLargeBlobs`, and `authenticatorReset`.

Supported CTAP 2.1 extensions:
- `hmac-secret` (WebAuthn `prf`): per-credential UV/non-UV secrets derived via `TPM2_HMAC` with a non-exportable keyed-hash primary key (zero secrets written to disk).
- `credProtect` (levels 1–3): enforces user verification for discoverable and `allowList` assertions.
- `credBlob`, `minPinLength`, and `largeBlobKey` / `largeBlobs`.

Discoverable credential metadata (`rpId`, `userId`, `userName`, `displayName`, `credProtect`, `credBlob`, `largeBlobKey`, per-credential `signCount`) is persisted to `$XDG_CONFIG_HOME/tpm-fido/resident-credentials.json` (`-resident-store`), PIN hash/length/retry-counter state to `$XDG_CONFIG_HOME/tpm-fido/pin-state.json` (`-pin-store`), and large blobs to `$XDG_CONFIG_HOME/tpm-fido/large-blobs.bin`. All three stores are transparently encrypted at rest with AES-256-GCM using a TPM-derived storage key (legacy plaintext files are migrated automatically on next write), and a single-instance advisory `flock` prevents concurrent daemons from racing.

### Windows Hello mode (internal user verification)

By default, tpm-fido advertises CTAP 2.1 built-in user verification (`uv:true` + `pinUvAuthToken`, alongside `FIDO_2_1`) whenever a PIN is set. In this mode the browser shows **no PIN box**: it drives `getPinUvAuthTokenUsingUvWithPermissions` and tpm-fido verifies the user in a **single prompt** (satisfying both UV and UP without a second confirmation popup), using:
- `fprintd-verify` fingerprint verification when an enrolled finger is detected, falling back automatically to PIN (`-uv-method auto|pin|fprintd`).
- A native GTK3 Hello PIN dialog (`tpm-fido-tray --prompt-pin`) that auto-submits when the PIN length matches, shows inline wrong-PIN retries, and falls back to `pinentry` if `tpm-fido-tray` is not on `$PATH`.

The mode is a persisted, per-user toggle (`$XDG_CONFIG_HOME/tpm-fido/uv-config.json`, override with `-uv-config <path>`), **on by default**, flipped live from the "Windows Hello mode" switch in the `tpm-fido-tray` manager window — no restart needed. Turn it off to fall back to plain clientPIN behaviour (the browser collects the PIN).

Non-resident (classic allowList-based) WebAuthn and legacy U2F both continue to work unchanged and require no local state. `CTAPHID_KEEPALIVE` keeps browser HID sessions alive during user prompts, and `CTAPHID_CANCEL` aborts pending prompts cleanly.

## tpm-fido-tray

`tpm-fido-tray` is an optional companion GUI: a system tray icon (with a live status line in the tray menu) that opens a GTK3 manager window for setting/changing the PIN (with confirmation), toggling Windows Hello mode, filtering sites by search, viewing passkeys (with display names, usage counts, and `credProtect` badges), deleting individual credentials, clearing a PIN lockout (`Unlock`), or performing a `Factory Reset`. The window auto-refreshes while open and talks to the running `tpm-fido` daemon over a local `0600` Unix control socket (`$XDG_RUNTIME_DIR/tpm-fido.sock`).

If `tpm-fido-tray` is found on `$PATH`, the `tpm-fido` daemon launches it automatically once its control socket is ready (pass `-no-tray` to disable this). It can also be launched manually or from an application menu.

Requires GTK3 and `libayatana-appindicator3` (or `libappindicator3`) at build and run time — see Dependencies below.

## Status

tpm-fido has been tested to work with Chrome and Firefox on Linux, including CTAP2 resident-key registration/authentication with PIN-based user verification against webauthn.io and GitHub, in both the default Windows Hello mode (authenticator-side PIN prompt) and the browser-collected clientPIN fallback — including that credentials registered in one mode authenticate in the other.

## Installation

```
git clone https://github.com/idkreally001/tpm-fido
cd tpm-fido
make install
```

This builds both `tpm-fido` and `tpm-fido-tray` and installs them to `~/.local/bin`, along with a `.desktop` entry so `tpm-fido` starts automatically on login (`~/.config/autostart/tpm-fido.desktop`) and an application-menu entry for `tpm-fido-tray` (`~/.local/share/applications/tpm-fido-tray.desktop`). Make sure `~/.local/bin` is on your `$PATH`.

To remove everything the installer added:
```
make uninstall
```

To just build the binaries without installing anything system-wide:
```
make build
```

## Running

In order to run `tpm-fido` you will need permission to access `/dev/tpmrm0`. On Ubuntu and Arch, you can add your user to the `tss` group.

Your user also needs permission to access `/dev/uhid` so that `tpm-fido` can appear to be a USB device.
I use the following udev rule to set the appropriate `uhid` permissions:

```
KERNEL=="uhid", SUBSYSTEM=="misc", GROUP="SOME_UHID_GROUP_MY_USER_BELONGS_TO", MODE="0660"
```

To ensure the above udev rule gets triggered, I also add the `uhid` module to `/etc/modules-load.d/uhid.conf` so that it loads at boot.

To run (after `make install`, or from `./tpm-fido` in the repo root after `make build`):

```
# as a user that has permission to read and write to /dev/tpmrm0:
tpm-fido
```
Note: do not run with `sudo` or as root, as it will not work.

## Dependencies

- `pinentry` must be available on the system for presence/PIN confirmation prompts. If you have gpg installed you most likely already have `pinentry`.
- Building/running `tpm-fido-tray` additionally requires GTK3 (`gtk3` / `libgtk-3-dev`) and an AppIndicator library (`libayatana-appindicator` on modern distros, or `libappindicator3` on older ones) for the system tray icon. `tpm-fido` itself has no GUI dependency beyond `pinentry`.
