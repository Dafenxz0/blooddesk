# Linux desktop delivery

1. Keep the CLI dependency graph unchanged. Add the opt-in Linux readiness
   pipe, verify the root build and tests, and check the existing IPC path.
2. Build the optional native window with a sibling-process supervisor. Verify
   that starting is explicit, secrets are hidden, errors are recoverable, and
   stopping, closing or losing the window cannot leave an owned host active.
3. Verify the native controls on X11, document installation, network exposure
   and renderer requirements, then review the integration before release.

Native Wayland capture, new authentication modes and a new viewer are outside
this change. The existing host owns capture, authentication and HTTP.
