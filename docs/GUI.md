# The desktop app

Run `lablink` without arguments, or open **LabLink** from the applications
menu. A first-run wizard asks for a site name and the networks LabLink may
use, and starts the background service.

![Devices of the current site](screenshots/devices-site.png)

- **Site selector** (top bar): every site with its state, **Auto**, **All
  Sites** and **Manage Sites...**. Choosing a site is a manual override;
  **Auto** returns to detection.
- **Devices:** the current site with its READY / DEGRADED / NOT READY state,
  a card per device, and **Other Sites** below (AWAY, not checked).
- **Discovered:** untracked hosts with MAC, SSH port and host-key
  fingerprints. **Connect securely...** names a host, shows its
  fingerprints for you to confirm and sets up SSH login
  ([onboarding](onboarding/README.md)); **Track without SSH...** only watches
  whether it is reachable.
- **Device page:** where the device is in Adopt -> Trust -> SSH login ->
  Managed, the explanation of any problem with buttons that fix it, and
  every identity and health detail.
- **Health:** the read-only doctor checks of the current site. A device
  with `availability: on_demand` that does not answer is shown as
  blue-grey **asleep/off (expected)**, not as a failure.
- **Files:** a local and a remote pane for a verified device, drag and drop
  between them, and a transfer queue with progress and verification
  ([FILES.md](FILES.md)).
- **Sites:** create and rename sites, choose their networks and active
  scanning, turn automatic detection on or off per site, and see the
  detection signals.
- **Settings:** monitoring interval, history retention, terminal, per-device
  runtime settings and the background service.

| Site selector | Sites |
|---|---|
| ![The site selector](screenshots/site-selector.png) | ![Managing sites](screenshots/sites.png) |

| Files | Health |
|---|---|
| ![Files workspace with an upload in the queue](screenshots/files-workspace.png) | ![Health with one device asleep/off (expected)](screenshots/health.png) |

![Settings, Appearance](screenshots/settings-appearance.png)

Screenshots use fixture data only and are regenerated with
`scripts/capture-readme-gui.py` and `scripts/capture-onboarding-gui.py`.
