# WireGuardMenu

A thin macOS menu-bar GUI on top of `wg-quick` — a drop-in replacement for the
App Store WireGuard app for setups that need `PostUp`/`PostDown` rules.

## Why

The App Store WireGuard app (built on Apple's NetworkExtension) **cannot run
`PostUp`/`PostDown` scripts**, and it brings a tunnel's IPv6 up as a `/120`
subnet address on the point-to-point `utun`. macOS then does neighbor discovery
for that on-link prefix, which `utun` can't answer, so **all tunnel IPv6
blackholes** — even the gateway.

`wg-quick` (from Homebrew `wireguard-tools`) honors `/128` verbatim and runs
`PostUp`, which is exactly what the IPv6 fix needs (re-asserting the `::/0`
default route via the tunnel). So the tunnel is driven by `wg-quick`; this app
is just a **status display + up/down toggle** on top of it. It never parses or
edits your config files.

## What it does

- Lives in the menu bar (lock icon: filled = connected, open = off).
- Auto-discovers every `*.conf` in `/opt/homebrew/etc/wireguard`.
- Shows per-tunnel status, endpoint, last handshake, and transfer counters.
- One click to activate/deactivate each tunnel (runs `wg-quick up/down`).
- No Dock icon; refreshes every 10s.
- Menu bar too full and the icon hidden behind the notch? Open the app again
  (Spotlight, Finder, `open -a WireGuardMenu`) and a small control window
  appears with the same status and toggles. The login-item launch at boot
  stays silent in the menu bar.

## Requirements

```sh
brew install wireguard-tools wireguard-go
```
Plus the Xcode command-line tools for building (`xcode-select --install`).

## Install

```sh
git clone <this-repo> ~/wg-menubar   # or copy the folder there
sudo bash ~/wg-menubar/install.sh
```

`install.sh` will:

1. Build `WireGuardMenu.app`.
2. Install a **tightly-scoped, passwordless** sudo rule to
   `/etc/sudoers.d/wg-menubar` so the app can toggle without a password prompt.
3. Optionally copy the app to `/Applications` and add it as a login item.

### The sudo rule

`wg-quick` needs root. Status (connected/off) is read from
`/var/run/wireguard/<name>.name` and needs **no** privilege; only *toggling* and
*stats* use `sudo`. The installed rule grants your user, without a password,
**only** these exact commands:

```
/opt/homebrew/bin/wg show all dump           # read-only stats
/opt/homebrew/bin/wg-quick up <tunnel>        # per discovered tunnel name
/opt/homebrew/bin/wg-quick down <tunnel>
/bin/cat /var/run/wireguard/<tunnel>.name     # read root-only name->utun map
```

(The `.name` file that maps a config name to its `utunN` interface is
`-r--------` root-owned, so the app reads it through this exact, per-tunnel
`cat` entry to attribute stats correctly.)

There are **no path wildcards** — deliberately. A rule like `wg-quick up *`
would allow `sudo wg-quick up /tmp/evil.conf`, whose `PostUp` runs as root. The
rule lists literal tunnel names instead, so re-run `install.sh` after adding a
new tunnel.

Prefer a password prompt on every toggle instead of a standing rule? Skip
`install.sh` and adapt the app to shell out via
`osascript -e 'do shell script "…" with administrator privileges'`.

## Build only (no install)

```sh
bash ~/wg-menubar/build.sh
open ~/wg-menubar/WireGuardMenu.app
```

## Coexistence with the boot LaunchDaemon

If you set up auto-start via `mac-wg-quick-setup.sh`, the LaunchDaemon
`com.user.wireguard.wg0` still brings `wg0` up at boot. This app just
toggles/monitors that same tunnel — they don't conflict. To disable auto-start:

```sh
sudo launchctl bootout system /Library/LaunchDaemons/com.user.wireguard.wg0.plist
```

## Files

| File | Purpose |
|------|---------|
| `WireGuardMenu.swift` | The app (AppKit `NSStatusItem`, no dependencies). |
| `build.sh` | Compiles the `.app` bundle with `swiftc`. |
| `install.sh` | Builds, installs the scoped sudo rule, optional login item. |

## Uninstall

```sh
sudo rm -f /etc/sudoers.d/wg-menubar
rm -rf /Applications/WireGuardMenu.app ~/wg-menubar/WireGuardMenu.app
# remove the login item in System Settings > General > Login Items
```

## Notes

- Ad-hoc code-signed on build so the login item / menu-bar identity is stable.
- Config *editing* is out of scope — edit `wg0.conf` with a text editor (as
  root) as before; the app picks up changes on the next toggle.

## Development

```sh
bash build.sh   # compile WireGuardMenu.app
bash test.sh    # run the process-helper tests (timeouts, lingering children, thread leaks)
```

"Sudo permission probe failed" in the menu means the `sudo -n -l` check could not
run or timed out; it says nothing about the sudoers rule. Quit and relaunch the
app; if it recurs, run `sample WireGuardMenu 5` and look for threads stuck below
`run(_:_:timeout:)`.
