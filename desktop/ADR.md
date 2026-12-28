# Optional Linux desktop and host ownership

Approved on 2026-12-28 after native component and host lifecycle review.

The Linux `bd_gui_run` stub returns -1. Linking `ui` in the CLI would add
native graphics requirements to server and Windows builds. Reusing Windows
`--gui-ipc` would mix credentials with log output before the viewer is ready.

Build `blooddesk-desktop` separately with Blood `ui` and a small, attributed
subset of bloodcn. Keep the root lockfile and Windows GUI independent. The
Linux launcher runs its sibling `blooddesk host --desktop-v1` only on request.
It owns one child and reads one bounded, versioned readiness record from an
anonymous pipe on fd 3. The host sends it after initializing the viewer and
closes the pipe. Other diagnostics stay separate. Only the direct child may
be stopped or reaped. Parent death kills the child even on a GUI crash.

The host generates a fresh PIN. The UI hides pairing secrets until requested
and never appends them to a URL. The existing listener serves pairing data over
HTTP on all interfaces. Show this before starting and open the local viewer
only on request. Access rules, capture, and network protocols remain unchanged.

Rollback by removing the optional launcher and desktop entry. Earlier hosts
cannot report readiness and the launcher must stop them on failure or timeout.
