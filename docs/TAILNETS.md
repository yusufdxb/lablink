# Tailnets

LabLink can follow one or more [Tailscale](https://tailscale.com) networks.
Every machine of a configured tailnet appears in `lablink status` and can be
used with `lablink ssh`, `exec`, `scp`, `trust`, `inspect` and `doctor`
without being added to the configuration.

```yaml
tailnets:
- id: personal            # the system tailscaled
  name: Personal
- id: lab2                # a second, independent tailscaled
  name: Lab Two
  socket: /run/tailscale-lab2/tailscaled.sock
  usernames: [labuser]    # login names to try on its machines
sites:
  ...
```

| Key | Meaning |
|---|---|
| `id` | Used in `id/machine` references; distinct from every site id. |
| `name` | Shown in `lablink status`. |
| `socket` | Control socket of the `tailscaled` for this tailnet. Unset: the system's own (at most one entry). |
| `usernames` | Login names to try, in order. `lablink set MACHINE --user NAME` overrides them for one machine. |
| `binary` | The `tailscale` command, if it is not on `PATH` (on macOS: nor in the Tailscale app). |

A build without this feature refuses a configuration that has `tailnets:`.

## How it works

- **Discovery.** Each `tailscaled` is asked for its machines every 15 s by a
  task of its own. A new machine becomes a device named after its MagicDNS
  name. One that has been missing for two minutes is forgotten with its pins.
  Phones and TVs are listed but not checked.
- **Routing.** Connections use `tailscale --socket=... nc ADDRESS PORT` as the
  ssh `ProxyCommand`. No route, DNS or firewall change is needed, so the
  second `tailscaled` can run unprivileged in userspace mode.
- **Same address in two tailnets.** Inside the daemon an address always
  includes its tailnet, so the two machines are never confused.
- **Same name.** A configured device keeps its name; the tailnet machine is
  `id/machine`. A name that exists in two tailnets only is ambiguous and
  needs the `id/`. The USE AS column of `lablink status` shows what to type.
- **Same machine in two networks.** It is recognized by its pinned host key,
  which then applies on both. When a device's own address does not answer,
  `ssh`, `exec` and `scp` use the same machine on the other network and say
  so. Writing `id/machine` or `site/device` forces one network. A host-key
  mismatch is never routed around.
- **Trust.** A new machine is *unpinned* and `ssh` refuses it until you run
  `lablink trust MACHINE --fingerprint SHA256:...`.
- **Failures.** A tailnet that is logged out or whose `tailscaled` is down is
  shown as such with its machines as last seen. They turn GRAY, not RED, and
  nothing else is affected.

`lablink tailnets [ID] [--json]` shows only the tailnets. Tailnet machines are
listed in the `tailnets` field of `lablink status
--json`, not in `devices`. Plain `lablink doctor` does not check them, so
enrolling a machine changes no existing script or exit code.

## In the app

**Sites > Tailscale > Use my Tailscale network** (also a step of the first
setup) writes the entry above for the system's `tailscaled`. Nothing is
trusted by it. A second `tailscaled` is configured by hand.

The machines are on the Devices page under **Through Tailscale**, wherever you
are, and can be used in Files, Health and ROS Connect like any device. One that
is not connected is *Offline*, never a failure.

## Devices of a site you are not at

A configured device whose `expected_ips` has its address in the system's
tailnet is used through the tailnet while its site is AWAY:

- only at that address. The site's private addresses may be anybody's machines
  where you are now, and are not contacted;
- under the same rules for host keys. A key that differs from the pinned one is
  a security stop as always;
- only if this computer itself has an address in that tailnet (not with a
  `tailscaled` in userspace mode);
- `site_state` stays `away`, and `tailnet` in the JSON of a device says which
  tailnet it is in and whether it is connected there. `lablink status` and
  `doctor` without a device still list the sites you are at only.

## One device in a tailnet (`remote:`)

`remote.tailscale` gives a configured device a second path, for when nothing
answers at its addresses on a local network or its site is AWAY. Unlike
`tailnets:` it tracks no other machine.

```yaml
sites:
- id: home
  name: Home
  devices:
  - name: box
    expected_ips: [192.168.1.20]          # optional, tried first
    host_key_fingerprints:                # required
    - SHA256:...
    remote:
      tailscale:
        address: 100.64.0.7               # or box.tail1234.ts.net
        tailnet: tail1234.ts.net          # the tailnet's MagicDNS suffix
        node_id: nAbC123CNTRL             # recommended: `ID` in `tailscale status --json`
  - name: inner                           # reached through box, also from away
    via: box
    expected_ips: [192.168.50.20]
```

The path exists only while `tailscaled` confirms all of it: this computer is
connected to that `tailnet`, exactly one machine there has the `address`, and
it is the node with `node_id`. Otherwise the device is not contacted over
Tailscale at all, a path in use is dropped, and `lablink status DEVICE` says
why. It is asked every 15 s and, on macOS, at once after a network change or
sleep. On top of that the same pinned host key is verified as on a local
network. A wrong key is a MISMATCH and the device is refused. A Tailscale
address listed elsewhere for such a device (`expected_ips`) is ignored.

The path uses this computer's own Tailscale, or an entry of `tailnets:` that
is in the named tailnet. A device cannot have both `remote:` and `via:`. Once
connected over the tailnet, LabLink stays on it until it fails or you arrive
at the device's site.

## macOS

The Tailscale app is enough; its command need not be on `PATH`. LabLink finds
it in `/Applications/Tailscale.app` and uses it only if the bundle is intact
and carries Tailscale's own code signature (Mac App Store or standalone
build), checked again whenever the app changes. `tailscale nc` works with the
app, so connections are made as on Linux. `socket:` is only for a
second, separately installed `tailscaled`.

## A second tailscaled on Linux

`/etc/systemd/system/tailscaled-lab2.service` (replace `USER`, the account
`lablinkd` runs as):

```ini
[Unit]
Description=Tailscale node agent for the lab2 tailnet
Wants=network-online.target
After=network-online.target

[Service]
Type=notify
User=USER
ExecStart=/usr/sbin/tailscaled --tun=userspace-networking --statedir=/var/lib/tailscale-lab2 --state=/var/lib/tailscale-lab2/tailscaled.state --socket=/run/tailscale-lab2/tailscaled.sock --port=41642
Restart=always
RestartSec=5
StateDirectory=tailscale-lab2
StateDirectoryMode=0700
RuntimeDirectory=tailscale-lab2
RuntimeDirectoryMode=0700
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl enable --now tailscaled-lab2
tailscale --socket=/run/tailscale-lab2/tailscaled.sock up \
  --shields-up --accept-dns=false --accept-routes=false
```

Keep `--shields-up`: in userspace mode `tailscaled` forwards incoming
connections to this computer's loopback, which would expose services that
listen only there. Do not add `ExecStopPost=tailscaled --cleanup`, which acts
on the system instance.
