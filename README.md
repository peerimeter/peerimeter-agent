# Peerimeter Agent

A headless WireGuard mesh agent for Linux, macOS and Windows, with an
experimental Nix-on-Droid Android VPN backend. It supports offline static
configuration and optional enrollment in a Peerimeter service. Connections are
direct WireGuard connections; there is no relay.

## Install

Install the latest release on Linux or macOS (system-wide with `sudo`, or
per-user without `sudo`):

```sh
curl -fsSL https://agent.peerimeter.app/install.sh | sudo sh
```

On Windows, run from an elevated PowerShell session, then open a new elevated
PowerShell window so the updated machine `PATH` is loaded:

```powershell
irm https://agent.peerimeter.app/install.ps1 | iex
```

On eligible fresh interactive installs, the installer launches
`peerimeter-agent configure` automatically (skip with `--skip-configure` on
Unix or `-SkipConfigure` on Windows). See the
[installation guide](docs/README.md#release-installation) for version selection
and install options.

## Usage

The examples below assume a system-wide Linux/macOS installation. For a
per-user installation, invoke `sudo "$HOME/.local/bin/peerimeter-agent" ...`
instead of `sudo peerimeter-agent`. On Windows, run the same commands without
`sudo` in an elevated PowerShell session.

### Guided setup and managed enrollment

```sh
# Optional service install/enable, join a network, and start the service
sudo peerimeter-agent configure

# Join directly (interactive prompt chooses browser or QR code authorization)
sudo peerimeter-agent join

# Join with explicit QR code authorization (enter the 8-digit code from another device)
sudo peerimeter-agent join --api-url https://service.example.com --auth-mode qr_code

# Join with a network-scoped token
sudo peerimeter-agent join --token-file /secure/join-token.txt
```

### Status and service management

```sh
sudo peerimeter-agent status
sudo peerimeter-agent wg
sudo peerimeter-agent service status
sudo peerimeter-agent service start
sudo peerimeter-agent service logs
```

If `status` cannot reach the local agent, check its configuration and
`peerimeter-agent service status`. Use `--debug` on the failing command to see
the resource and the control operation.
Errors from the native service process are also written to the daemon log;
`--debug` includes available resource, operation and stack details.

### Offline static WireGuard mode

```sh
peerimeter-agent generate-example --directory ./mesh
peerimeter-agent validate-config --config ./mesh/peer-a.yaml
sudo peerimeter-agent run --config /absolute/path/to/peer.yaml
```

## CLI reference

Run `peerimeter-agent <command> --help` for command options. Use
`peerimeter-agent --help` for general options and `peerimeter-agent help` for
the full command list.

`--debug` adds concrete resource paths and diagnostic details to errors.
For `daemon`, it also includes service response details in background sync and
peer health warnings. Supported environment variables:

| Variable | Supported values and behavior |
| --- | --- |
| `PEERIMETER_WG_ENGINE` | `auto` (default), `kernel`, or `userspace`. `auto` uses kernel WireGuard on Linux/Windows and the existing userspace backend on macOS/Android. `userspace` selects the embedded WireGuard engine and active-socket STUN. `kernel` is unavailable on macOS and Android. |
| `PEERIMETER_WG_BACKEND` | `native` or `android-vpn`; defaults to automatic platform selection. Android userspace mode requires `android-vpn` and a compatible companion app. |
| `PEERIMETER_LOG_FORMAT` | `console` (default), `text`, or `json`. `LOG_FORMAT` is used as a fallback when this variable is empty. |
| `PEERIMETER_ALLOW_INSECURE_DIRS` | `1` or `true` skips strict installation-directory ownership, permission and ACL checks; default is off. Symbolic-link and private-key checks remain enabled. |
| `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `XDG_RUNTIME_DIR` | On non-root Unix runs, absolute paths override the respective XDG base directories used for config, state, and runtime files. |

For example, to run with the embedded userspace engine on Linux after a
system-wide installation:

```sh
sudo env PEERIMETER_WG_ENGINE=userspace /usr/local/bin/peerimeter-agent run --config /absolute/path/to/peer.yaml
```

For a per-user installation, use its executable path:

```sh
sudo env PEERIMETER_WG_ENGINE=userspace "$HOME/.local/bin/peerimeter-agent" run --config /absolute/path/to/peer.yaml
```
On Android, set both `PEERIMETER_WG_ENGINE=userspace` and
`PEERIMETER_WG_BACKEND=android-vpn`. See the
[platform details](docs/README.md).

| Command | Description |
| --- | --- |
| `generate-example` | Create example mesh configs and fresh keys |
| `validate-config` | Validate a static YAML config and its key |
| `run` | Run every network YAML in `--config-dir` (or one with `--network`/`--config`); `--manage-hosts=false` disables hosts-file updates |
| `daemon` | Run configured networks, sync joined networks, watch config-dir for changes, and apply eligible managed update jobs |
| `configure` | Interactively install/enable the native OS service (optional; the menu or `--engine auto\|kernel\|userspace` writes `PEERIMETER_WG_ENGINE` to the persistent service environment, while an inherited `PEERIMETER_WG_ENGINE` only selects the CLI process engine), run `join` (browser or QR code authorization), and start the service if installed during the run. Invoked automatically after eligible fresh interactive installer runs unless `--skip-configure` / `-SkipConfigure` is passed (Unix upgrades with an existing binary and Windows installs that restart an existing service skip auto-configuration) |
| `join` | Enroll with a join token, browser authorization, or QR code authorization (`--api-url`, `--auth-mode browser\|qr_code`); maintenance-only networks cannot be joined as regular meshes, and new networks get an OS-selected free UDP port unless `--listen-port` is set |
| `credential` | Renew a valid managed CLI credential without repeating dashboard sign-in |
| `leave [network-id]` | Stop and remove selected enrollments. Omit the ID in a terminal to select networks; use ↑/↓ and space to choose. The list shortens long IDs and shows the full focused ID below it. Use a single selection with `--node-id` or `--api-url`; `--local-only` skips service contact and can clean an empty leftover runtime profile in the selected runtime directory. |
| `sync` | Refresh all joined networks or select one with `--network-id`; under `sudo`, detects managed credentials in the invoking user's state directory |
| `status` | Show local tunnel status and peer path health; empty leftover runtime profiles are ignored. Native backends support `--network` and `--watch`, while Android returns one snapshot and supports neither |
| `wg [show]` | Show all local WireGuard interfaces, peers, and available path health |
| `stop` | Stop all configured tunnels or select one with `--network`; Windows also closes unused WireGuardNT adapters when both network locks are free and a configured tunnel address matches |
| `service install` | Install and register the native OS service; repeat `--env KEY=VALUE` to set service-only environment variables |
| `service start` / `service stop` / `service restart` | Start, stop, or restart the installed service; console output uses complete English sentences, while `--json` keeps machine-readable state values |
| `service status` | Show whether the native service is installed and running |
| `service logs` | Show or follow native service runtime logs |
| `service uninstall` | Remove service registration, keeping config and keys |
| `uninstall` | Remove the tracked agent installation and managed data |
| `stun [local-udp-port]` | Probe the public UDP mapping with STUN and print the result when complete |
| `info` | Show version, environment and resolved directories |
| `version` | Show version information |
| `check-update` | Check whether a newer version is available |
| `self-update` | Update an installed agent to the latest or a selected stable release |
| `maintenance preflight\|start\|stop\|reload\|status\|update\|confirm-ssh\|recover` | Manage the independent maintenance WireGuard tunnel and remote-safe updates; `--config` selects a WireGuard config, `--network-id` selects a joined network's generated config |

Browser authorization can partially succeed when an approved network already
has a saved join token: that token and its local configuration are preserved,
and the network is listed as skipped. Run
`peerimeter-agent leave <network-id> --local-only` before rejoining it; reuse
the existing node ID to update its server peer, or remove the old peer in the
dashboard before changing IDs.

Peer endpoint-observation and recovery-attempt timestamps shown by `wg` use
the CLI process's local time in `YYYY-MM-DD HH:mm:ss` format; the timezone
offset is omitted.

Managed `join` rejects a public `IP:port` already registered by another node
in the network and retries STUN with higher WireGuard listen ports, starting
at the previous port plus one. Requests to the service also retry transient
connection failures and selected server errors up to five times with exponential
backoff after the initial request; endpoint conflicts use the port retry instead.

For enrolled networks, the daemon checks the public IP about every five minutes
and schedules an endpoint refresh at startup, after an IP or underlay change, or
when a peer path degrades. Only explicit `PEERIMETER_WG_ENGINE=userspace` mode
probes STUN through the active WireGuard UDP socket. Kernel backends and the
legacy macOS userspace backend probe the configured listen port separately;
this briefly stops and restarts the managed tunnel and interrupts traffic.
STUN is best-effort and does not guarantee that a NAT or firewall accepts peer
traffic. Startup logs include the selected `backend`, `wireguard_engine`, and
`stun_socket` fields; `shared-wireguard-socket` means STUN uses the active
WireGuard UDP socket.

Managed peer registrations report the selected WireGuard engine, backend, and
STUN socket type for the dashboard's peer details. On Termux, the agent also
reports `TERMUX_APP__VERSION_NAME` when that environment value is available and
safe to send. Registrations include the join authentication type; they never
include the join token or CLI device ID in peer listings.

Managed remote update jobs are handled only by an eligible native service
installed with `service install` on supported Linux, macOS, and Windows
architectures. The service verifies the exact stable release artifact digest,
then stops and restarts the managed service to apply the update. Foreground
`daemon` runs and static/offline agents do not advertise update capability.
See the [managed update details](docs/README.md#managed-remote-updates).

Peer path health comes from the local WireGuard runtime. An idle peer with
insufficient recent evidence stays `unknown`. See the
[health-state definitions](docs/README.md#peer-path-health).
Joined networks can report these observations and try direct endpoint recovery
with a PostgreSQL-backed service. See the
[recovery behavior and platform limits](docs/README.md#managed-endpoint-recovery).

Press Ctrl-C to stop `run` or `daemon`. Foreground shutdown allows up to 20
seconds for tunnel cleanup, including the Android companion's forced-stop
fallback, then exits if shutdown is still blocked. The timeout message can add
up to 100 milliseconds. Windows native services use the service manager's stop
handling instead. A forced exit can leave the tunnel or managed hosts entries
active. Use `peerimeter-agent stop` for Android; on native backends, restart the
same network. Hosts recovery requires hosts management enabled for that network
and the same hosts file.

Daemon mode also maintains marked hosts-file entries for named peers with
WireGuard host addresses (`<peer-name>.<network-name>`). Managed peer names
default to their service node IDs (normally hostnames); static YAML peers can
set `name`. Entries are refreshed as peer state changes and removed on normal
shutdown or full uninstall. A forced exit can leave marked entries behind until
the next `run`. Set `--hosts-file PATH` to choose another file. Linux and
Windows default to their system hosts files; Nix-on-Droid defaults to
`/etc/custom_hosts`. Hostname resolution through the Nix-on-Droid DNS forwarder
is handled by the companion app when that DNS integration is available. On
Android, daemon sync applies peer changes by restarting the VPN tunnel.

## Project status

**Phase 0 complete · Phase 1 complete · Phase 2 self-update complete.** The
standalone agent, services, installers and native uninstall are verified on the
CI architectures. See the [shared progress tracker](https://github.com/peerimeter/.github/blob/main/docs/planning/progress.md)
for tested commits and remaining limitations.

## Detailed guide

The [agent guide](docs/README.md) covers source builds, installation, static
configuration, managed enrollment, services, local control, output formats,
verification and platform-specific behavior.
