# Sites

A **site** is a place you work at: a robotics lab, an office, a workshop, a
club, a test facility, a home network. Each site has its own networks and
devices. For example, Site Alpha can contain a lab network, a robot network, a
workstation and a robot reached through another device. Site Beta can use
different networks and devices, even if some device names overlap.

- **Auto (the default).** LabLink infers where you are from non-secret
  signals: the subnets this computer is attached to, interface names, the
  default gateway's address and MAC address, the Wi-Fi network name (a hint
  only), devices of a site seen on the local link, and, strongest of all,
  devices that present their pinned SSH host key on the site's own networks.
  A subnet alone is weak evidence (many places use `192.168.1.0/24`); a
  recorded gateway MAC that differs voids it. `lablink site` shows the
  evidence and a confidence of high, medium or low.
- **AWAY sites are not failures.** (A device that is in your Tailscale network
  too can still be used: [TAILNETS.md](TAILNETS.md#devices-of-a-site-you-are-not-at).) Devices of a site you are not at are not
  probed and are reported GRAY with `site_state: away`, never RED. Your
  laptop leaving the lab is not an outage.
- **UNKNOWN** means two sites match equally well (for example the same
  subnet and nothing else). Their devices are checked, an unreachable one is
  not reported RED, nothing is scanned, and bare names stay ambiguous until a
  host key, a gateway MAC or your choice settles it.
- **Manual override.** `lablink site use site-beta` (or the site selector in
  the app) makes a site active by hand; `lablink site use auto` returns to
  detection. The choice survives restarts.
- **All Sites.** `lablink status --all` and the app's **All Sites** view list
  every site; AWAY ones are shown as such and never counted as failures.
- **Names can repeat across sites.** Every device has a canonical reference
  `site/name` (`site-alpha/jetson`). A bare name works when it is unique, or
  when exactly one of the matching devices belongs to a site LabLink is
  confident you are at. Otherwise LabLink refuses to guess (exit 8):

  ```text
  Ambiguous device 'jetson':

  Site Alpha / jetson
  Site Beta / jetson

  Use:
    lablink ssh site-alpha/jetson
    lablink ssh site-beta/jetson
  ```

- **Adding a site.** At the new place run `lablink site add "Site Beta" --scan
  10.20.30.0/24` (or use **Sites -> New site** in the app). Attached networks
  record their interface, gateway, gateway MAC and Wi-Fi name so the site is
  recognized on the next visit.

A configuration written before sites existed (top-level `networks:` and
`devices:`) keeps working: it is read as one site called `default`, and the
cache is migrated on first start. LabLink writes the `sites:` layout the next
time it saves the file.
