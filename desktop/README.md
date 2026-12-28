# BloodDesk for Linux desktops

`blooddesk-desktop` is an optional native window for the X11 host. It starts
with sharing off. The CLI, server and Windows GUI build independently.

![BloodDesk with sharing stopped](linux.png)

**Only start on a trusted network.** The existing host listens on all IPv4
interfaces, including reachable VPN interfaces. Anyone who can reach TCP
port 21118 can fetch the viewer over HTTP and read the pairing code it
contains. That code includes the PIN and can grant remote control. Hiding
the code in this window does not change what the host serves. Blood is
pre-alpha and the cryptography is unaudited.

## Build and run

Use Linux 5.9+ with glibc 2.34+ (`close_range`), an X11 session, Clang 19+
plus the [Blood 0.0.25 Linux UI prerequisites](https://github.com/anomalyco/blood/blob/v0.0.25/pkg/ui/README.md).
Install a Vulkan driver and wgpu-native v29 with headers and shared library.
On Ubuntu the development packages include `libwayland-dev`, `libxcb1-dev`,
`libxcb-randr0-dev`, `libxcb-render0-dev`, `libxkbcommon-dev`, `libfreetype-dev`,
`libharfbuzz-dev` and `libfontconfig-dev`. Install `xdg-utils` to open the
viewer. The existing host uses X11, Xext and Xtst at runtime. Native Wayland
capture is unavailable. XWayland may only expose part of your desktop.

For a private SDK, put your Clang wrapper under the SDK's `bin` directory,
headers under `include` and wgpu-native under `lib`. Set `BLOOD_CC` to the
wrapper as described in the UI guide. A headless build can pass tests and
still exit with status 2 at launch if the renderer or display is missing.

From the repository root, use the toolchain matching each lockfile.

```sh
blood toolchain install 0.0.24
blood toolchain install 0.0.25
BLOOD_TOOLCHAIN=0.0.24 blood pkg fetch
BLOOD_TOOLCHAIN=0.0.24 blood build -o blooddesk
(cd desktop && blood pkg fetch && blood build -o ../blooddesk-desktop)
./blooddesk-desktop
```

Keep both executables from the same revision together in a trusted directory.
For an application menu entry, place both in a directory on the desktop
session's `PATH` and install `desktop/blooddesk.desktop` in
`~/.local/share/applications/`. Run `blooddesk-desktop` directly to launch
the Linux window. The `blooddesk ui` command keeps its existing behavior.

## Sharing

1. Choose **Start host**. If startup fails, check the X11 display, port 21118
   and the adjacent `blooddesk` executable. Stop any other host separately.
2. Use **Show details** to read the session PIN and Android access code.
   Enter the code in the Android app or visit the displayed address from
   another device. The host selects a Tailscale-range address when available,
   otherwise a LAN address. A loopback address only works on this computer.
3. **Open local viewer** opens `http://127.0.0.1:21118/` in your default
   browser. It opens the same network service. Closing the tab leaves sharing
   active. **Stop host** or close the desktop window to end this host and its
   current connection. This terminates the child immediately, so finish file
   transfers and release remote keys first.

The host generates a fresh PIN. It retains the existing host identity and
honors a previously saved unattended password. The desktop never saves or
copies the PIN and does not start tunnels or relay servers.

## Verification and components

```sh
(cd desktop && blood check --all-errors && blood lint && blood test)
desktop/tests/run.sh
```

The native supervisor test uses a stand-in sibling without opening a network
port. It exercises partial reads, failed and stalled startup, oversized input,
duplicate starts, stop, host loss, unrelated children and supervisor death.
For a live smoke test use an isolated X11 display, disposable `XDG_CONFIG_HOME`
and a network isolated from other machines. Check start, reveal and hide,
viewer launch, stop, restart and window close. Confirm the listener disappears.

[`src/components.blood`](src/components.blood) adapts the Blood button, badge,
card and typography primitives from [bloodcn at 61e18c4](https://github.com/dazacode/bloodcn/tree/61e18c43eec5372071c5197008e61724f54c890c/shadcn)
under [MIT](LICENSE.bloodcn). The full 0.0.23 kit uses a retired motion API.
The window, layout and controls use native `ui` and `ui.kit` from Blood 0.0.25.
Only the process supervisor is implemented in C in this package.
