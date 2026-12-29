# Peerimeter Agent: Detailed Guide

A headless WireGuard mesh agent for Linux, macOS and Windows, with optional service API integration for sharing network and node configuration.
Static mode configures peers with local YAML and runs direct WireGuard
connections without an API server, enrollment, MQTT or STUN. No relay or
desktop application.

[Install](#release-installation) · [Build](#quick-start-from-source) ·
[Configure](#offline-configuration) · [Commands](#foreground-and-local-control)
· [Services](#native-service) · [Remove](#full-removal-versus-service-removal) ·
[Verify](#verification)

## Project status

**✅ Phase 0 complete · ✅ Phase 1 complete · ✅ Phase 2 self-update complete**

The standalone agent, directory separation, migration, services, installers and full
uninstall passed native tests and independent review.
Linux/macOS/Windows agent links, local control, native services and installers
are verified for the CI architectures below. Exact code SHAs, run links and
remaining limitations are tracked in the [shared project progress
tracker](https://github.com/peerimeter/.github/blob/main/docs/planning/progress.md).

| Platform (native CI architecture) | Native tunnel | Service manager | Runtime privileges |
| --- | --- | --- | --- |
| Linux (amd64) | Kernel WireGuard by default; optional wireguard-go userspace TUN | systemd | root / kernel or TUN networking privileges |
| macOS (arm64) | Embedded wireguard-go, native utun | launchd | root |
| Windows (amd64) | Bundled WireGuardNT by default; optional wireguard-go with Wintun | Windows Service | Administrator / LocalSystem |
| Nix-on-Droid (Android/arm64, experimental) | Legacy app GoBackend by default; optional agent-owned wireguard-go over the app's VpnService TUN | Android foreground VPN service | Same app UID and Android VPN consent |

`PEERIMETER_WG_ENGINE=auto|kernel|userspace` selects the engine. With no
setting, Linux and Windows keep their kernel backends, macOS keeps its current
userspace backend, and Android keeps the legacy app-owned GoBackend. Setting
`PEERIMETER_WG_ENGINE=userspace` enables the embedded WireGuard engine and its
shared UDP socket for both WireGuard traffic and STUN mapping discovery on all
four platforms. Android userspace mode also needs
`PEERIMETER_WG_BACKEND=android-vpn` and the companion app update that supports
the userspace TUN descriptor protocol. `kernel` is rejected on macOS and
Android. `PEERIMETER_WG_BACKEND` still selects the Android VPN integration
(`android-vpn`) versus the native backend.

At tunnel startup, logs identify the selected `backend`, `wireguard_engine`,
and `stun_socket`. `stun_socket=shared-wireguard-socket` confirms active-socket
STUN multiplexing is enabled.

Managed registrations also send these runtime values to the service for peer
details in the dashboard. Termux reports `TERMUX_APP__VERSION_NAME` only when
it is present and valid. The registration includes its join authentication
type; the service omits the private CLI device ID from peer-list responses.

Active-socket STUN discovery is available in userspace mode. Linux and Windows
kernel mode retain the standalone STUN fallback; with port-translating NAT,
that probe cannot report the external port mapped for the WireGuard socket.

macOS requires no separate `wg` or `wireguard-go` executable. Windows requires
the complete agent package, including its pinned `wireguard.dll`; the agent
verifies its hash and signature before creating a native adapter. No WireGuard
GUI/MSI is required for the default kernel engine. The package also includes
the pinned, signed Wintun 0.14.1 `wintun.dll` for Windows userspace mode; the
agent verifies its hash and signature before loading it. Linux kernel mode
requires kernel WireGuard support; userspace mode uses the system TUN device.
The Nix-on-Droid backend requires the companion app with WireGuard support and
manages one tunnel at a time. Peer records default to `/etc/custom_hosts`, which
the Nix-on-Droid app shares with Termux. Use `--hosts-file PATH` to select a
different file. The app's DNS forwarder does not yet read these records, so
hostname resolution is not available yet. Android applies peer configuration
changes by stopping and restarting the VPN tunnel; daemon sync does this
automatically in legacy mode. Userspace mode applies peer-only changes live;
endpoint, key, and keepalive updates are live. Changing VPN interface
addresses or peer `AllowedIPs` requires a restart. Android `status` returns a
single snapshot and does not support `--network` or `--watch`.
Android is not part of the native CI matrix.

Windows installations created before Wintun was included must use the verified
installer once to add it and migrate the ownership inventory; the older
self-update reader rejects packages containing a new DLL. Android users must
update the companion app to the FD-capable release before setting
`PEERIMETER_WG_ENGINE=userspace`; the previous app release cannot provide the
TUN descriptor.

## Quick start from source

Requires exact **Go 1.27.4**. Each repository builds independently.

```sh
export GOTOOLCHAIN=go1.27.4
go test ./...
go build -o bin/peerimeter-agent ./cmd/peerimeter-agent
./bin/peerimeter-agent generate-example --directory ./local-example
./bin/peerimeter-agent validate-config --config ./local-example/peer-a.yaml
sudo ./bin/peerimeter-agent run --config /absolute/path/to/peer.yaml
```

Keys must belong to the effective runtime user. For a foreground root process,
create the examples as root or copy/protect the key with root ownership before
running. Never commit generated private keys. On Windows build
`bin/peerimeter-agent.exe` and place the verified WireGuardNT DLL beside it.

The generator creates a **new** directory with two fresh X25519 keys and paired
configs. Loopback endpoints and separate UDP ports are examples; use reachable
numeric IP:port endpoints for separate devices. Each device needs a unique mesh
address. A userspace reference peer or separate network namespaces are needed to
test encrypted traffic on one host without local routing shortcuts.

Use `generate-example --directory ./mesh --peers 3` for three configs, each
listing the other two peers. When generating on one target machine, add
`--stun-peer 1` (or its one-based peer number) to probe that machine's public
UDP mapping and place it in the other generated configs. The remaining remote
endpoints still require their actual reachable addresses; see
[the examples guide](../examples/README.md).

## Release installation

Install scripts are hosted at [agent.peerimeter.app](https://agent.peerimeter.app):
`install.sh` for Linux/macOS and `install.ps1` for Windows. A public release is
required before the default latest-release install can succeed.
The site is published from this repository's `docs/` directory on `main`; its
latest-release label is loaded directly from GitHub Releases when the page opens.

Linux and macOS releases provide a direct executable and a checksummed license
notices file (for example, `peerimeter-agent-linux-x86_64`). Windows releases
provide a ZIP with the executable, signed WireGuardNT DLL and notices (for
example, `peerimeter-agent-windows-x86_64.zip`).

The installers default to the latest stable release and detect OS/architecture.
Release asset names follow the Nix system naming convention (`x86_64` and
`aarch64`) and do not include the version; the installer selects the version
from the release tag. Explicit versions and absolute installation directories
are supported. By default, root installs put the executable in `/usr/local/bin`,
notices in `/usr/local/share/doc/peerimeter-agent`, and inventory and installer
locks in `/var/lib/peerimeter-agent-install` so the lock remains available after reboot.
User installs use `~/.local/bin`, XDG data/state directories, and a lock in the
persistent state directory. Windows stores program files under Program Files
and per-install metadata under `ProgramData\Peerimeter\Installations`. When a
custom Unix `--install-dir` is selected without the other directory flags, its
inventory, lock and documentation go into a sibling `.peerimeter` resource
directory. The binary locates default inventory from the current user's state
directory (or the system state directory for root installs); running it as a
different user therefore does not fall back to another user's inventory. A
protected `.install.ref` is written beside the binary only
when a non-default `--data-dir` is selected.

Both installers report progress as they resolve or download the release, verify
the package, install files and register the protected `.install.yaml` inventory.
Inventories from older releases are read and converted when the installation is
next registered or updated.

### Linux and macOS

```sh
# Install the latest release using root or per-user directory defaults.
curl -fsSL https://agent.peerimeter.app/install.sh | sh

# Override resource directories when needed.
curl -fsSL https://agent.peerimeter.app/install.sh | sh -s -- --install-dir "$HOME/.local/bin" --doc-dir "$HOME/.local/share/doc/peerimeter-agent" --data-dir "$HOME/.local/state/peerimeter-agent" --lock-dir "$HOME/.local/state/peerimeter-agent"

# Select a version and install it system-wide.
curl -fsSL https://agent.peerimeter.app/install.sh | sudo sh -s -- --version v0.1.0

# Termux can use its standard writable prefix without a directory permission override.
curl -fsSL https://agent.peerimeter.app/install.sh | sh -s -- --install-dir "$PREFIX/bin"

# Running the checked-out script also works:
sh docs/install.sh --version latest --install-dir "$HOME/.local/bin" --doc-dir "$HOME/.local/share/doc/peerimeter-agent" --data-dir "$HOME/.local/state/peerimeter-agent" --lock-dir "$HOME/.local/state/peerimeter-agent"
```

### Windows

```powershell
# Run from an elevated PowerShell terminal.
# Download and run the hosted installer.
Invoke-WebRequest -Uri https://agent.peerimeter.app/install.ps1 -OutFile install.ps1
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\install.ps1

# From a repository checkout only:
.\docs\install.ps1
.\docs\install.ps1 -Version v0.1.0 -InstallDir 'C:\Program Files\Peerimeter'
.\docs\install.ps1 -Version latest -InstallDir 'D:\Tools\Peerimeter Agent'
.\docs\install.ps1 -DocDir 'D:\Peerimeter\Docs' -DataDir 'D:\Peerimeter\State' -LockDir 'D:\Peerimeter\Locks'
```

The process-scoped execution policy applies only to this PowerShell session.
Organization Group Policy may still block scripts; follow your organization's
policy in that case.

The installer adds the installation directory to the machine PATH. Open a new
PowerShell window to run `peerimeter-agent` or its short alias `pma` by name.
Windows installs `pma.cmd` as a small wrapper beside the agent executable.
Linux and macOS create `pma` as a symlink beside the agent binary. Full uninstall
removes the current alias and, on Windows, the PATH entry. If an old `pma.exe`
remains in the installation directory, remove it manually; Windows can run
`pma.exe` before `pma.cmd`.

### Package verification

Release downloads use HTTPS and the release SHA-256 manifest. This authenticates
the download origin and checks integrity; a detached agent release signature is
not claimed. The Windows DLL also has its pinned hash and official Authenticode
signature. For an offline Unix install, supply a local binary and notices file
with `--binary`, `--notices`, `--sha256` and `--notices-sha256`; Windows accepts
a local ZIP with `-Archive` and `-SHA256`. Installers replace program files
only; they preserve configuration and keys. Installation ancestor owner and
permission checks are disabled; unexpected symbolic links and reparse points
remain rejected. The managed Unix `pma` symlink must point directly to the
adjacent agent binary. Key files and managed inventory files retain their
private-file checks.
`peerimeter-agent self-update` explicitly updates a registered installation to
the latest stable release by default. `--version vX.Y.Z` selects an exact
stable release tag; downgrades are refused. Managed update jobs can also pass
`--sha256 sha256:<64-hex-digits>` to pin the platform artifact digest. The
updater checks the release metadata, the `SHA256SUMS` entry and downloaded
artifact against that digest before installation. It displays the current and
target versions, then asks for confirmation before upgrading. In a terminal,
a Yes/No selector is shown with Yes selected by default; use `y`/`n`, arrows,
or Enter. Non-terminal
input accepts `y` or `yes`. Pass `--yes` to skip the prompt. If no new version
is available, it reports that without prompting. The command selects
the package for the current OS and CPU, then checks it against the release
`SHA256SUMS` file downloaded over HTTPS. This is an integrity check using the
GitHub release trust channel; it does not claim a detached release signature.
The latest-release check uses a TUI spinner in a terminal. During the update, a
spinner appears above a progress bar that advances across steps without
resetting; redirected output uses start/completion lines. With
`--json`, progress stays on stderr and the final result remains on stdout.
Startup checks may notify about an update, but never replace a running agent.

```sh
peerimeter-agent self-update       # show versions and ask before upgrading
peerimeter-agent self-update --yes # upgrade without prompting
peerimeter-agent self-update --version v1.2.3 # choose an exact stable release
```

With `--json`, the result includes the current and latest version; the
confirmation prompt is written to stderr so stdout remains valid JSON.

The updater verifies the protected installation inventory and each recorded
program-file hash before making changes. It replaces only those inventoried
files, preserving the recorded install, documentation, data and lock
directories and all configuration, keys, state, runtime paths and service
profiles. A running foreground profile prevents an update. For managed
services, it stops the service and waits for the agent to release its profile
locks before updating program files. It then starts the service and waits for
the local status endpoint. If the updated service does not become
ready, it restores the previous files and inventory hashes and restarts the
previous service. The update needs the same filesystem and service privileges
as the existing installation. On Windows, a helper launched from the verified
new package replaces the running executable after the update command exits;
the bundled WireGuardNT DLL must remain byte-for-byte identical and retains its
existing pinned hash and Authenticode checks.

The update replaces program files only; it does not migrate or delete
installation data. Linux and macOS finish the update synchronously. Windows
reports that the helper has started; the helper completes replacement and
service readiness checks in the background. Use `peerimeter-agent status` to
confirm the service is running. The updater records each multi-file replacement
in the install lock directory. If Windows recovery is needed, `self-update`
starts a separate protected helper and reports `recovery_scheduled`; that helper
restores the recorded files after the installed process exits. Uninstall refuses
to proceed while recovery is pending.
Recovery is operator-triggered rather than an automatic boot action.

### Managed remote updates

### Maintenance-protected remote updates (Phase 7.b)

`peerimeter-agent maintenance` manages an independent OS-managed WireGuard maintenance tunnel (`pm-support.conf`) so administrators retain SSH access while `self-update` stops and restarts the main agent.

The maintenance tunnel uses the agent's embedded WireGuard implementation on all supported desktop platforms:
- Linux: kernel WireGuard support and `root`/`CAP_NET_ADMIN`; the agent manages the interface, addresses and routes through `wgctrl` and netlink. `systemd` is required for `systemd-run`.
- macOS: `root` privileges and `launchd`; a separate launchd helper keeps the embedded WireGuard/utun session running while the main agent updates.
- Windows: the bundled WireGuardNT driver and Administrator privileges; a separate LocalSystem service keeps the embedded WireGuardNT tunnel running while the main agent updates. The helper executable, verified driver DLL and config are staged in the protected Peerimeter state directory.

On macOS and Windows, the OS-managed helper is started by `maintenance start` and stopped by `maintenance stop`. The hidden `maintenance run-tunnel` command is reserved for launchd and the Windows Service Control Manager. A private config copy is stored under `maintenance-services` in the platform's Peerimeter state directory so the privileged helper does not read a user-writable source file.

Before upgrading from an older agent that started maintenance tunnels with
`wg-quick` on macOS or the `WireGuardTunnel$<interface>` service on Windows,
stop that tunnel with the older agent's `maintenance stop --config <path>`.
The embedded helpers do not adopt those legacy macOS and Windows services.

For a managed node, configure at least one maintenance peer in the Service and
run `pma sync` first. Sync writes the generated `pm-support.conf` under that
network's existing `managed/<network-id>` state directory alongside its other
managed files. `pma maintenance start` uses the standalone config at the root of
the agent state directory when it exists; `--state-dir` changes which state
directory supplies this default. An explicit `--config` always takes precedence.
Otherwise, the command selects a managed config automatically when exactly one
is available. Passing `--network-id` skips standalone config lookup and selects
that network's managed config. If several networks have maintenance configs,
select one explicitly:

```sh
sudo pma sync
sudo pma maintenance start --network-id <network-id>
```

For `stop`, `reload` and `status`, when neither `--config` nor `--network-id`
is supplied, a saved pending update's config path takes precedence. Managed
update SSH confirmation and recovery state lives under
`managed/<network-id>`; pass `--network-id` to `confirm-ssh` or `recover` to
select that state.

For a manually provisioned WireGuard config, pass its path with `--config`.
Starting the command does not create maintenance keys or peer configuration.

- `peerimeter-agent maintenance preflight` — verifies independent keys, non-overlapping addresses, narrow `AllowedIPs`, endpoint `host:port` syntax, and desktop OS support (Android/Nix-on-Droid uses LAN SSH or console access instead because `VpnService` allows one active VPN per user/profile).
- `peerimeter-agent maintenance update --yes` — runs preflight, starts the maintenance tunnel, requires a fresh authenticated SSH session over the maintenance IP (`confirm-ssh --channel maintenance`), and launches the update under an OS-managed service (`systemd-run` on Linux, `launchd` on macOS, `schtasks.exe` on Windows) independent of the initiating SSH session.
- After the updated agent is locally ready, `confirm-ssh --channel main` verifies a fresh SSH login over the main network before tearing down the maintenance tunnel. If the update or reachability check fails, maintenance access is retained through rollback and can be restored after reboot with `peerimeter-agent maintenance recover`.

The service can queue an exact stable release update for a managed node. Only
an eligible native service installed with `service install` on supported Linux,
macOS, or Windows architectures advertises this capability. Static/offline
agents and foreground `daemon` or `run` processes do not receive remote jobs.
The agent verifies the service-pinned artifact digest, applies the update with
the installed service privileges, and restarts the service. Windows reports
completion only after its replacement helper commits the files and confirms
service readiness; a rollback remains a failed update.

The service may restart the managed tunnel during installation. A job that
cannot start or complete is reported as failed and can be retried from the
dashboard. Use `service status` and `peerimeter-agent version` after the job to
confirm the running installation.

### Publishing a release

Push release commits to `main` to start **CI**. The
workflow uses the lockfile-verified `ietf-tools/semver-action` to read
Conventional Commits since the latest stable tag: `feat` bumps minor and
patch-level changes bump patch. While the project remains on `0.y.z`, breaking
changes also use the next minor version (for example `v0.14.0` to `v0.15.0`);
the GitHub release description must start with **Breaking changes included** and
summarize the compatibility paths removed and required operator action. If
commits do not call for a version bump, the release job is skipped. Manually running the
workflow runs CI and creates package artifacts using the selected input version,
but does not publish a GitHub release. Native installer checks run on Linux,
macOS and Windows; GoReleaser cross-builds both `x86_64` and `aarch64` assets
for all three platforms, creates the Windows ZIP and `SHA256SUMS`, and publishes
the matching version tag and release. It does not reject or rewrite commits
during normal CI.

## Offline configuration

See the [version 1 schema](../schemas/static-v1.schema.json) and [paired
examples](../examples/README.md). Unknown or duplicate YAML fields, invalid keys,
conflicting addresses/routes and endpoints captured by tunnel routes are
rejected before changing OS state. Endpoints are numeric IPv4:port or
`[IPv6]:port`; validation never performs DNS lookups. Private keys live in
`private_key_file`, resolved relative to the configuration file.
`network.cidr` is an optional canonical private IPv4 prefix for service-managed
networks; when supplied it must be between `/8` and `/30`. Offline static
configurations do not need it.

Linux/macOS keys must be regular, singly linked files owned by the effective
runtime user, with no group/other access (normally `0600`). macOS extended ACLs
are rejected too; remove them with `chmod -N`. Windows key files require an
allowlisted owner/DACL; only the current user, SYSTEM and Administrators may
have access. Symlinks/reparse points and broadly readable keys are rejected.
Parent directories must be trusted.

For constrained environments where those directory checks cannot be satisfied,
set `PEERIMETER_ALLOW_INSECURE_DIRS=1` (or `true`) for the agent process to skip
strict installation-directory ownership, permission and ACL checks. This does
not permit symbolic links or reparse points, and private key file checks remain
in force. Leave this unset for normal use.

An optional peer `name` supplies the hostname part of the system hosts entry.
When an agent runs as a daemon, it records peers with a single-address
WireGuard `AllowedIPs` prefix (`/32` or `/128`) as
`<peer.name>.<network.name>` using that tunnel IP, not the peer's UDP endpoint.
Managed peer names come from the service node ID (by default the joining
machine's hostname); for offline YAML, set `name` explicitly. The agent uses the
cross-platform `txeh` library and comments each entry with its owning network so
refresh, normal shutdown, and full uninstall remove only Peerimeter-managed
lines. It clears stale records on startup, serializes updates from multiple
network runtimes, and stages file writes before replacing the hosts file.
Hosts-file updates require administrator/root privileges. Labels are lowercased
and normalized to DNS-safe ASCII. Labels longer than the DNS 63-byte limit are
shortened with a stable identity-derived suffix. A peer name already present in
an administrator entry is left untouched; collisions with another Peerimeter
network are reported. Peers without a name or WireGuard host address are omitted;
peer changes are refreshed every 30 seconds and when managed configuration is
reconciled.
On Nix-on-Droid, records default to `/etc/custom_hosts`, which is shared with
Termux; `--hosts-file PATH` overrides the path. The app's localhost DNS
forwarder does not yet parse this file, so use tunnel IP addresses until that
integration is available.

## Managed enrollment with join

To register with a network created in the service API and save its managed
configuration, run:

```sh
cat /secure/join-token.txt | sudo peerimeter-agent join --token-file -
# or read the token from an explicit file
sudo peerimeter-agent join --token-file /secure/join-token.txt
# or pass the token directly
sudo peerimeter-agent join --token 'BASE64URL_TOKEN'
# or authorize this CLI from the dashboard (HTTPS is assumed if omitted)
sudo peerimeter-agent join --api-url service.example.test
# or use QR code authorization (scan/open on another device, enter the 8-digit code)
sudo peerimeter-agent join --api-url service.example.test --auth-mode qr_code
# or start the guided setup (optional service install + enable, then join)
sudo peerimeter-agent configure
# or start the no-token flow from a non-interactive POSIX shell
sudo peerimeter-agent join --api-url https://service.example.test </dev/null
```

With no token input or `--api-url`, an interactive terminal offers API URLs
saved for existing managed networks. The final selector option opens a custom
URL field prefilled with `https://`; choosing a saved HTTP service also reuses
its recorded insecure-HTTP setting. Selecting an API URL starts browser
authorization. Non-interactive automation can pass `--api-url` to use the same
flow, or provide a token through `--token`, `--token-file`, or `--token-file -`
for standard input. Token input takes precedence over
`--api-url`; `--token` and an explicit `--token-file` cannot be used together.
The dashboard asks the signed-in administrator to select one or more existing
networks and approve a named CLI credential. The CLI uses a short-lived,
single-use authorization code with PKCE and a callback bound to an ephemeral
IPv4 loopback port. In an interactive terminal, you can paste the full callback
URL while the CLI also listens for a loopback callback. This works when the
browser runs on a different machine, such as with SSH: open the printed
authorization URL locally, then paste the browser's final address bar URL into
the SSH terminal. The agent checks that it matches this authorization request
and validates its state before exchanging the code. That URL does not contain
the resulting credential. The default output is a short console summary; pass
`--json` for machine-readable output. Browser enrollment summarizes each approved network
separately, including its registered peer count.

The consent page's device-name field defaults to the resolved `--node-id`
(the local hostname when the flag is omitted). This is only the dashboard label
for the CLI credential; the selected node ID is still used for peer registration
even if the credential label is edited in the browser.

If the credential is still active, rotate it without opening the dashboard:

```sh
sudo peerimeter-agent credential renew --network-id home
```

The agent updates protected credential files only for networks in the returned
scope that are locally enrolled with the same CLI device and credential.
Other scoped networks and their saved join tokens are left alone. If the
command reports that local credentials need recovery, rerun it with
`--network-id` set to a locally enrolled network using that credential. The
agent resumes the saved rotation and can finish updating files after the
previous token's short recovery window has expired. After that window, the
service accepts only an exact retry of the saved rotation; the old token
cannot start a different rotation.

Browser enrollment stores the dedicated revocable service credential in the
agent's protected state directory in a protected `.token` file for each
eligible approved network, alongside that network's managed metadata. Each
file holds the same CLI credential, scoped to the complete set of networks
approved in the latest browser enrollment. An approved network that already
has a saved join token is skipped; its join token and local configuration are
preserved while other eligible networks can be enrolled. The result lists
skipped network IDs and recovery steps. Run
`peerimeter-agent leave <network-id> --local-only` before rejoining a skipped
network; local-only leave keeps its server peer registration, so reuse the
existing node ID to update that peer, or remove the old peer in the dashboard
before changing IDs. Reauthorizing the same installation replaces its scope,
so approve every existing network whose sync access should continue. If a
network is omitted, its stale local CLI token is removed while
its configuration and running tunnel remain; reauthorize it or use
`leave --local-only` to remove its local enrollment. An enrollment token remains
scoped to one network. Revoking the CLI credential blocks future API authentication but does not stop an
existing tunnel or delete node registrations. An agent may continue using its
cached configuration while offline and after a sync is rejected. To remove
access fully, an administrator must delete the network's peer registrations
and the operator must stop/leave the network on the agent.

For a development service using remote plain HTTP, pass `--allow-insecure-http`
deliberately. HTTPS is required by default; local loopback HTTP is allowed for
development. If `--api-url` has no scheme, the CLI prepends `https://`. This
opt-in sends enrollment or CLI credentials without TLS.

`join` generates a local WireGuard key if needed, registers its public key and
the default-route physical interface's addresses, then receives a tunnel IPv4
address from the network's API-configured CIDR. It selects a peer's LAN address
when the reported CIDRs overlap; otherwise it uses that peer's STUN-observed
public UDP mapping. It saves the managed configuration as
`<config-dir>/<network-id>.yaml`, the peer's WireGuard private key as
`<config-dir>/<network-id>.key`, and the enrollment token or CLI credential as
`<state-dir>/managed/<network-id>.token`, then exits without
starting a tunnel. To start every registered network, run
`sudo peerimeter-agent daemon --config-dir /etc/peerimeter` on Linux or macOS.
Starting the tunnels requires administrator/root privileges. On Linux/macOS,
a service installed without `--config` loads every YAML file in its config
directory and runs the daemon. The daemon syncs each joined network at startup
and every five minutes afterward by default, and detects added or removed
network YAML files while it is running.
Companion maintenance networks are reserved for the independent support tunnel;
they do not appear in CLI network authorization and cannot be joined as regular
agent meshes. Join the parent mesh network instead.
The `.key` file is the peer's long-lived WireGuard private key; the `.token`
file is a protected network-scoped credential used to authenticate sync requests. The
YAML file records the network and points to the private key. To refresh
registration, repeat the same token and any original
`--node-id` and `--listen-port` values.
If a browser CLI credential receives HTTP 401, retry browser authorization with
`join --api-url` for the same service and the same `--node-id`. The service
rotates the credential for that CLI installation, and the agent can replace it
without deleting the existing WireGuard key or configuration. For a network
join token that receives HTTP 401, obtain a fresh join token from the dashboard
and retry `join` with the same `--node-id`; after registration succeeds, the new
token is saved locally. Neither recovery requires `leave --local-only`. A
different credential cannot silently replace a saved browser CLI credential. Use
`peerimeter-agent leave <network-id> --local-only` before switching from a saved
join token to browser enrollment, or when you intentionally need a local reset.
For browser enrollments created before configuration fingerprints were stored,
reauthorization can refresh the credential while retaining the existing
configuration. If the CLI reports that it cannot verify that configuration,
stop the tunnel, back up and inspect the network YAML and key, then move them
out of `config-dir` before retrying browser authorization. `leave --local-only`
retains unverified files and does not stop that tunnel automatically.
That command does not contact the service. Check the dashboard and remove a
stale peer before re-enrolling only when you are changing identity or replacing
a server registration. After a successful re-enrollment, verify the active
peer and keep it; reusing the same node ID updates its existing record. The
normal error
does not include response details; `--debug` adds the sanitized service URL,
request method, status, or transport failure category without printing the
token or 401 response body.
Without `--node-id`, the node ID defaults to the machine hostname; without
`--listen-port`, a new network gets a free UDP port selected by the operating
system. Rejoining a network preserves its current port unless `--listen-port`
is supplied. Changing either on a later Join
can register a different node or update the peer port. The shared token remains
stored after the command exits. If a `run` process is active, restart it after
changing `--node-id` or `--listen-port`; a running process keeps its loaded
configuration. Removing the protected
`state-dir/managed/<network-id>.token` file only deletes the local credential;
the service-side node record remains. `leave <network-id>` stops that tunnel,
unregisters this node, then removes the joined YAML, private key, token,
self-unregistration key and metadata. This requires the service's
self-unregistration endpoint and a registration created by an agent that
supports the revocation key. Older registrations must be removed by an
administrator and rejoined before `sync` can add the key or `leave` can revoke
them. Rejoining with the same node ID updates that node's registration.
Choosing another node ID leaves the old record in place unless it is separately
removed.

Run `leave` in a terminal to choose one or more joined networks. Use the
arrow keys to move, Space to select, and Enter to leave the selected networks
when at least one is selected. Escape, `q`, or Ctrl+C cancels. An error for one
selected network is reported by ID, and the command continues with the remaining
selections. Scripts and `--json` require `leave <network-id>`. When using
`--node-id` or `--api-url`, pass a network ID or select only one network.

If the same network is also present in `service.yaml`, remove or migrate that
snapshot before leaving so the daemon cannot load it again.
If `service.yaml` is invalid, repair it or move it out of `config-dir` before
retrying `leave`.

If the service credential has been revoked or the service is unreachable, use
`peerimeter-agent leave <network-id> --local-only` to stop a managed local
tunnel and remove enrollment-owned configuration, key, credential, and metadata
without making an API request. It retains configuration or keys whose ownership
cannot be verified. The command cannot determine the
server peer state; check the dashboard and remove the peer if it is still
registered.

Join tokens and CLI credentials require HTTPS by default, while HTTP URLs on
`localhost` or a loopback IP are allowed automatically for local development.
For a non-local service using plain HTTP, pass `--allow-insecure-http` to
`join`. This sends enrollment or CLI credentials without TLS and should only be
used on a trusted network.

The dashboard uses the service-wide API key for management. An agent's join
token is scoped to its selected network. STUN is probed on the configured WireGuard
listen port during registration. The service rejects a public IP:port already
registered by another node in the same network. On that specific conflict,
`join` retries STUN and registration with higher WireGuard listen ports, starting
at the previous port plus one, and saves the first accepted port. It checks the
other locally configured networks before choosing a port and stops after 32
additional candidates. If STUN is unavailable, same-LAN peers
can still connect. UDP hole punching is best-effort and direct-only: symmetric
NATs and UDP-blocking firewalls can prevent a connection. TURN/relay fallback
is not included. A CIDR match only chooses a LAN candidate; a WireGuard
handshake is still needed to verify reachability. Static `run --config` remains
fully independent of the service API.
Overlapping RFC1918 ranges do not prove that two machines share a reachable LAN;
if an unreachable LAN candidate is selected, join currently does not fall back
to the public endpoint automatically.
The daemon checks the public IP about every five minutes, with jitter, and
refreshes the endpoint candidate at startup, after a detected public-IP or local
underlay change, and when a peer path degrades. Userspace WireGuard probes
through its active UDP socket without stopping the tunnel. Kernel WireGuard
briefly stops and restarts the managed tunnel to probe the configured listen
port, causing a short interruption. STUN reports the mapping seen by its
server, which can differ on destination-dependent NATs. If the system's default
route uses a virtual/VPN interface and no physical default route can be
selected, `join` fails closed instead of reporting another interface's
addresses.

Agent requests to the service retry transient connection failures and HTTP
408, 429, 500, 502, 503, and 504 responses up to five times after the initial
request, with exponential backoff starting at 250 ms. Other client errors,
including endpoint conflicts, are not retried by the HTTP layer.

## Foreground and local control

```sh
sudo peerimeter-agent daemon --config-dir /etc/peerimeter
sudo peerimeter-agent status
sudo peerimeter-agent status --network network-id --watch
sudo peerimeter-agent sync       # refresh all joined peers and reconcile their tunnels
sudo peerimeter-agent stop       # stop all configured tunnels and clean up routes
```

To disable system hosts-file management explicitly:

```sh
sudo peerimeter-agent daemon --manage-hosts=false --config-dir /etc/peerimeter
```

On Windows, run the same commands from an elevated terminal.

Use `run` instead of `daemon` when you want the tunnels without scheduled sync.
The daemon runs each configured network in its own runtime, calls `sync` once
when that network starts, then every five minutes by default. Change the period
with `--sync-interval` (for example, `--sync-interval 2m`). A failed sync is
logged and retried at the next interval; it does not stop the tunnel. The
native service installed by `service install` uses `daemon` automatically.
Start it with `daemon --debug` to include service response details in background
sync and peer health warnings.
Both `run` and `daemon` manage hosts-file entries by default; pass
`--manage-hosts=false` to disable those updates. The flag also applies to
`--config` and multi-network runs. Linux and Windows use their system hosts
files by default. Nix-on-Droid uses `/etc/custom_hosts`; pass `--hosts-file PATH`
to choose another path. The app's DNS forwarder does not yet consume this file.
The same `--hosts-file` option is available on `stop` and `uninstall` to clean
records from a non-default file.

For a network joined with `join`, `sync` refreshes this node's primary physical
interface and local addresses in its service registration, then downloads the
latest peer list and applies it to that network's active configuration. Sync
updates every joined network by default; pass `--network-id` to select one.
`--config`, when used, must identify the selected active file; sync refuses to
update a different file. On Windows, sync also refuses UNC paths
for the active configuration. With one joined network, it is selected
automatically. A joined network without saved YAML service metadata must be
rejoined, or synced with both `--api-url` and `--node-id` on every invocation.
For that recovery, pass `--network-id` and repeat `sync` separately for each
affected network. Without the required metadata or overrides, sync returns an
error instead of reloading local configuration. Manual overrides apply only to
that invocation; scheduled daemon sync does not reuse them. Rejoin the network
to save YAML metadata and restore scheduled sync.
When `sync` runs through `sudo` without an explicit `--state-dir`, it checks
the invoking user's standard XDG state directory for managed credentials if
the root state directory has none. The credentials remain subject to the same
private-file ownership, permission and ACL checks; the root command trusts only
the UID supplied by `sudo`. Its local control requests continue to use the
root runtime directory, matching a root-owned `run` or `daemon`.

`sync` preserves the registered public endpoint while publishing fresh local
interface addresses. The daemon handles candidate discovery and path
verification during [managed endpoint recovery](#managed-endpoint-recovery).

| Command | Output or action |
| --- | --- |
| `status` | Readable state for configured networks, peer path health, and native service state. Empty leftover runtime profile directories are ignored. `--network` selects one and `--watch` requires a selection when ambiguous. Android returns a single snapshot and supports neither option |
| `wg` / `wg show` | WireGuard interfaces, peers, and available path health. `--network` selects one |
| `stop` | Stop all configured tunnels; `--network` selects one. On Windows, it also closes an unused WireGuardNT adapter when both network locks are free and a configured tunnel address matches |
| `sync` | Refresh all joined network registrations and peer lists; `--network-id` selects one |
| `join` | Enroll with a token or browser authorization; save managed YAML, private key and protected credential |
| `leave [network-id]` | Stop and remove local enrollment. Omit the ID in a terminal to select networks with ↑/↓ and space; long list IDs are shortened, and the full focused ID appears below the list. Use `--local-only` to skip service contact; it also removes an empty leftover runtime profile in the selected runtime directory when no enrollment files remain. |
| `run` | Run configured tunnels; `--manage-hosts=false` disables hosts-file updates |
| `daemon` | Run configured tunnels, sync joined networks and watch config-dir for changes |

On Unix, running a command with `sudo` selects the system config, state and
runtime directories by default. `leave --local-only` can remove a leftover
runtime profile only from its selected runtime directory and only when the
caller has permission to remove it. Pass `--config-dir`, `--state-dir`, and
`--runtime-dir` explicitly when an operation needs to combine a user's saved
enrollment with a system-owned runtime directory.

Press Ctrl-C to stop `run` or `daemon`. Foreground shutdown allows up to 20
seconds for tunnel cleanup, including the Android companion's forced-stop
fallback, then exits if shutdown is still blocked. The timeout message can add
up to 100 milliseconds. Windows native services use the service manager's stop
handling instead. A forced exit can leave the tunnel or managed hosts entries
active. Use `peerimeter-agent stop` for Android; on native backends, restart the
same network. Hosts recovery requires hosts management enabled for that network
and the same hosts file.

`status` reads actual local adapter state through a protected Unix socket or
Windows named pipe and reports whether the native service is installed and
running. `service status` reports the same service fields independently of
tunnel status. `running` indicates interface state, not proven peer connectivity;
inspect real handshake timestamps and byte counters. A stopped or unreachable
agent returns an error.

`status --watch` refreshes the live status view every two seconds until you press
`q` or Ctrl-C. Set `--interval` to change the refresh period. With `--json`, watch
mode emits newline-delimited status snapshots and exits on a control error.
The interactive view shows the error and retries. If no local endpoint
answers, `status` checks the selected configuration directory for saved
configuration files. A foreground agent may have a separate configuration
selected through `run --config`. Use `--debug` to see the failing resource and
control operation, and `peerimeter-agent service logs` to diagnose an
unresponsive native service.

### Peer path health

The local runtime samples WireGuard every five seconds, including when nobody
is watching. Both commands show the effective peer endpoint and its raw
handshake and byte counters alongside the path health. JSON exposes
`path_health.state`, `path_health.evidence`, and, when available,
`path_health.endpoint_observed_at` and `path_health.last_verified_handshake`.
The observation time comes from the local runtime's first sample of the
effective WireGuard endpoint. `wg` formats endpoint-observation and last
recovery-attempt timestamps in the CLI process's local time as
`YYYY-MM-DD HH:mm:ss`; it omits the timezone offset.

- `healthy` means the agent observed a new WireGuard handshake while tracking
  that endpoint, within the last three minutes.
- `degraded` means outbound counter increases repeatedly exceeded the
  allowance for keepalives and handshake retries across a grace
  period with no inbound byte increase or verified handshake. The grace
  period is at least 30 seconds and at least twice the configured keepalive
  interval. Low-volume traffic and failed sends that are absent from the
  counters can leave a failing path `unknown`.
- `unknown` means there is insufficient recent evidence. This includes idle
  peers and endpoints that have just changed. When a handshake and endpoint
  change appear in the same sample, a later handshake can verify that path.

Health sampling is passive and works offline. Android's app-owned snapshot
does not currently include the local runtime's observation history.

### Managed endpoint recovery

The daemon reports directional WireGuard health every 15 seconds to an updated
service using PostgreSQL. It checks for rendezvous windows every five seconds.
Ordinary sync continues on the configured `--sync-interval`.
The minimum traffic grace is configurable with `--health-grace` and defaults
to 30 seconds. The keepalive setting can extend that minimum.

A changed primary interface or address set, a public-IP change, startup, or a
`degraded` path can trigger an endpoint refresh. A low-impact STUN check on an
ephemeral port runs about every five minutes, with jitter, to detect public-IP
changes. For a refreshed candidate, userspace mode probes through the active
WireGuard UDP socket. Kernel mode never closes or restarts the WireGuard
interface; instead it uses an ephemeral-port STUN probe and registers the
discovered public address with the configured WireGuard listen port (or prior
public endpoint port). Non-kernel listen-port probing also skips tunnel restart
and falls back to ephemeral-port STUN whenever any peer has an active
handshake. The existing advertised endpoint remains available as fallback. The
daemon refreshes the candidate at startup and at least every ten minutes while
recovery remains active. After
three failed refresh attempts it waits ten minutes before trying again, and
waits at least two minutes, plus jitter, between attempts. STUN does not
guarantee that destination-dependent NATs will use the same mapping for a peer.

The service gives both peers the same 35-second window. Each agent spends
up to 35 seconds if it joins the window in time. Offers with time remaining
are grouped when possible. During an attempt
the agent sends small UDP packets to the peer's tunnel address over the
existing WireGuard interface. A new authenticated WireGuard handshake
verifies the path. Fresh offers for peers that are already `healthy` locally
are skipped so one degraded peer does not re-probe healthy peers; a degraded
peer behind an expired asymmetric NAT mapping without
keepalive may remain degraded until traffic resumes or the local verification
window expires. The agent restores the earlier endpoint after an unverified
attempt. A verified endpoint stays active in memory while the corresponding
configured fallback remains the same. After a daemon restart, the agent can
revalidate its own recent verified endpoints from PostgreSQL during one
35-second window. Each path still needs a fresh authenticated handshake.
`status` and `wg` display the most recent attempt result. Static networks
remain offline.

Linux, macOS, and Windows use their existing native reconcile paths. The
app-owned Android VPN has no in-place endpoint update in its current
protocol, so coordinated recovery is disabled there. Symmetric NATs,
endpoint-dependent UDP mappings, and firewalls can prevent a direct
connection. The periodic IP check detects address changes; port-only NAT
mapping changes are refreshed on startup, after a degraded path, and during
recovery. Mixed-OS NAT recovery requires native validation.

### Delegate local control

Control defaults to the runtime identity and, on Windows, SYSTEM/Administrators.
To delegate control without administrator privileges, start/install with
`--operator <username-or-UID>` on Unix or `--operator <account-or-SID>` on
Windows. The authorized operator can use `status`, `sync` and `stop`
without sudo or elevation; secret files stay private. On Unix the state
directory and its parents must permit traversal; only the socket owner receives
control access.

### Configuration, durable state and disposable runtime

| Platform | Config and private keys (`--config-dir`) | Persistent state (`--state-dir`) | Local control (`--runtime-dir`) |
| --- | --- | --- | --- |
| Linux, non-root | `$XDG_CONFIG_HOME/peerimeter-agent` (default `~/.config/peerimeter-agent`) | `$XDG_STATE_HOME/peerimeter-agent` (default `~/.local/state/peerimeter-agent`) | `$XDG_RUNTIME_DIR/peerimeter-agent` (state directory fallback) |
| macOS, non-root | `$XDG_CONFIG_HOME/peerimeter-agent` (default `~/.config/peerimeter-agent`) | `$XDG_STATE_HOME/peerimeter-agent` (default `~/.local/state/peerimeter-agent`) | `$XDG_RUNTIME_DIR/peerimeter-agent` (state directory fallback) |
| Linux, root | `/etc/peerimeter` | `/var/lib/peerimeter-agent` | `/run/peerimeter-agent` |
| macOS, root | `/etc/peerimeter` | `/Library/Application Support/Peerimeter` | `/var/run/peerimeter-agent` |
| Windows | `%ProgramData%\Peerimeter` | `%ProgramData%\Peerimeter` | `%ProgramData%\Peerimeter` |

Overrides must be absolute. Unix directories are separate; on Windows an
explicit `--state-dir` also supplies the default config/runtime location unless
overridden. `run --config <file>` uses the original file directly and never
relocates it. Without `--config`, `run` and `daemon` load every YAML config in
`config-dir`; managed joins use `<network-id>.yaml`, while `service.yaml`
remains supported for an installed single-network profile. Each discovered
network gets its own state and runtime subdirectory under `state-dir/networks/`
and `runtime-dir/networks/`. Pass `--network <network-id>` to run one network.
On Unix, when `run` or `daemon` runs as root through `sudo` with `SUDO_HOME`
set and `$SUDO_HOME/.config/peerimeter-agent` present, it uses that directory
by default; `--config-dir` overrides it.
When `sync` runs through `sudo` without `--state-dir`, it also checks the
invoking user's standard XDG state directory for saved managed-network
credentials if none are present in the root state directory. It keeps using
the root runtime directory to contact a root-owned agent.
`run` reads the directory at startup. `daemon` watches it every two seconds:
adding a valid `<network-id>.yaml` starts that network, and removing the YAML
stops its tunnel. Invalid or conflicting updates are logged while existing
tunnels remain active. `service install` on Linux/macOS uses this same daemon
directory mode when `--config` is omitted. Install it before joining a network
if desired; the daemon waits for a YAML file to appear.
`status`, `wg`, and `stop` default to all configured networks. `status --watch`
requires `--network` when there are several. `sync` defaults to all joined
networks and accepts `--network-id` to select one. Relative key references
remain relative to each original YAML file.

Control commands use the selected `--runtime-dir`; custom runtime paths must be
supplied consistently. Persistent state locks prevent two managers for one state
across different runtime overrides, and a runtime lock prevents two states from
sharing a live control endpoint. Stopping removes disposable control resources;
keys and interface identity survive in their respective directories.

On Windows, `stop` also checks configured networks for leftover WireGuardNT
adapters after the runtime stop request. It only closes an adapter when that
network's state lock and adapter lock are free and one of its configured
interface addresses is present on the exact Peerimeter adapter. This lets a
later `stop` clean up an adapter left by an interrupted process without
stopping an active network.

Ordinary peer/endpoint changes reconcile in place without resetting unaffected
peers. Invalid updates leave the current tunnel running. Changing local network
identity or macOS/Windows addresses requires an explicit stop/start. Static mode
never contacts a control-plane API. No automatic NAT rediscovery is promised.

### Linux interface names

New Linux interface names use a lowercase ASCII slug of the network name;
runs of other characters become one hyphen. Slugs longer than 15 bytes use
their first eight bytes (trim trailing hyphen), `-`, and the first six hex
digits of SHA-256 of the immutable network ID. An empty slug uses those six
hash digits. Explicit names allow ASCII letters/digits/`._-`, up to 15 bytes,
excluding `.` and `..`.

`run --interface wg-prod` overrides YAML `interface.name` at initial setup. The
resolved selection persists and survives display-name changes. Existing
persisted interface names are retained, so upgrading does not rename an active
interface; newly generated names no longer use a `pm-` prefix. Implicit renames
and unrelated existing interfaces are rejected. Overrides are Linux-only; macOS
allocates an actual utun and Windows uses a stable network-derived alias.
The selected network and interface are stored in the private state file
`network.yaml`. Existing `network.json` state is no longer read or migrated.
Before upgrading, create `network.yaml` in the same state directory with the
existing `network_id` and `interface_name` values if you need to retain that
interface selection.

## Native service

Install the executable in a protected stable directory first. System service
installation requires administrator/root privileges and absolute paths:

```sh
sudo peerimeter-agent service install
sudo peerimeter-agent service start
sudo peerimeter-agent status
sudo peerimeter-agent service status
sudo peerimeter-agent service logs --lines 100
sudo peerimeter-agent service logs --follow
sudo peerimeter-agent service stop
sudo peerimeter-agent service restart
sudo peerimeter-agent service uninstall
```

Errors from commands running inside the native service process are written to
the daemon log. Use `--debug` to include available resource, operation and
stack details. If the configured log format or level is invalid, the error is
still recorded in JSON at the info level.

On Linux/macOS, omit `--config` to load all network YAML files from
`--config-dir` (default `/etc/peerimeter`) and run them like `daemon`. The
configuration directory, YAML files and keys must be root-owned and private
because the system service runs as root. The service watches for joined
networks to be added or removed while running. When invoked through `sudo`, the
operator defaults to `SUDO_USER`; pass `--operator`
to choose another authorized account. Supplying `--config` keeps the
single-network snapshot behavior. Windows uses the same subcommands in an
elevated terminal and retains the explicit snapshot flow. For example, install
the directory service on Linux/macOS, or an explicit snapshot service from
elevated PowerShell on Windows:

```sh
sudo peerimeter-agent service install --config-dir /etc/peerimeter
```

```powershell
peerimeter-agent.exe service install --config C:\ProgramData\Peerimeter\service.yaml
```

Pass service-only environment variables with repeatable `--env KEY=VALUE`
options. They are saved in the native service configuration and applied after
reboot; for example, select the userspace WireGuard engine with:

```sh
sudo peerimeter-agent service install --env PEERIMETER_WG_ENGINE=userspace --env PEERIMETER_WG_BACKEND=auto
```

On Windows, pass the same repeated options in elevated PowerShell, for example:

```powershell
peerimeter-agent.exe service install --config C:\ProgramData\Peerimeter\service.yaml --env PEERIMETER_WG_ENGINE=userspace
```

The values persist in the service unit/plist on Linux/macOS and in the
Peerimeter service registry key on Windows. Do not use this option for secrets
because service configuration can be read by administrators or other
privileged accounts.

Snapshot installation
copies the validated config/key to protected `service.yaml` and `service.key`;
the original files stay unchanged.

The `service migrate` command for the earlier combined Unix directory layout is
removed in v0.40.0. Before upgrading from v0.39.0, stop the service, back up its
configuration, key and persistent state, uninstall the old service, then install
v0.40.0 with separate config, state and runtime directories. Restore the backed
up configuration, key and data files with restrictive permissions, but exclude
the old state directory's `.profile` marker. The new registration creates a
marker for the v0.40.0 installation. If reusing the old state directory, remove
its existing `.profile` marker after backing it up and before installing or
registering v0.40.0.

Identical protected snapshots can be reused when reinstalling; different config
or key material requires an explicit migration. Failed registration rolls back
only snapshots created by that attempt. Installed secrets are never silently
overwritten. `service uninstall` preserves config, keys, interface selection and
logs. Top-level `uninstall --purge` removes the standard system log directory.
Boot activation and restart on failure use the native OS supervisor; foreground
and service modes use the same tunnel runtime. One named system service is
currently supported per machine.

Service runtime logs are written to the protected OS log directory:
`/var/log/peerimeter-agent/peerimeter-agent.log` on Linux,
`/Library/Logs/Peerimeter/peerimeter-agent.log` on macOS, and
`%ProgramData%\Peerimeter\Logs\peerimeter-agent.log` on Windows. Use
`service logs --lines N` to show recent entries or `service logs --follow` to
stream new entries. The active log is limited to 8 MiB, with three rotated
backups retained.

### Full removal versus service removal

`service uninstall` removes only service registration and preserves
configuration and keys. Top-level `uninstall` explicitly deletes all resources
tracked as owned by that installation, including installed identity and keys:

```sh
# Per-user installation: run as the user who installed it. Choose one:
peerimeter-agent uninstall
peerimeter-agent uninstall --yes
peerimeter-agent uninstall --purge

# Root installation: choose one:
sudo peerimeter-agent uninstall
sudo peerimeter-agent uninstall --yes
sudo peerimeter-agent uninstall --purge

# Select a root installation in a custom program directory:
sudo peerimeter-agent uninstall --install-dir '/opt/Peerimeter Agent'
```

Use `--purge` instead of the standard uninstall when you also want to remove
all contents of the tracked installation data/lock directories, profile config
and state directories (including `managed/`), agent-owned runtime directories,
default platform directories for standard installations, and any custom
`--config-dir`, `--state-dir`, or `--runtime-dir` passed to `uninstall`. The
confirmation list includes the files that will be removed.

Installers write a protected installation inventory. Full removal refuses
arbitrary untracked paths, preserves unrelated files and original source
configs by default, stops the owned service/agent first, and verifies
ownership/locks before deletion. `--purge` additionally removes all contents
inside the recorded installation data/lock directories and profile state, config,
and runtime directories (plus platform defaults and explicit `--purge` directory
overrides). Windows uses a
bounded helper after the running executable exits; a `pending` result names a
temporary receipt reporting eventual removal or remaining failures. The shared
system WireGuard driver is preserved. Repeated removal is safe; partial failures
remain reportable and retryable. Removal and
migration are natively verified; see the [shared project progress
tracker](https://github.com/peerimeter/.github/blob/main/docs/planning/progress.md)
for exact tested commits and remaining limits.

Without `--yes`, uninstall lists the files and directories to be removed and
asks for confirmation with the same terminal selector; non-terminal input
accepts `y` or `yes`. `--yes` skips the prompt for scripted use. Original source
config files outside the recorded directories remain untouched.

## CLI output

The traditional `wg show` listing (also the default for `wg`) is refactored from the [wgshow
example](https://github.com/zer0go/wgctrl-go/blob/47ad6fc7d7a95296fe893b49c1d4584b4eb6ac40/cmd/wgshow/main.go),
with [MIT attribution](../third_party/wgshow/README.md). It shows public keys,
endpoints, AllowedIPs, handshake age, traffic and keepalive. Private and
preshared keys never enter the renderer. Missing handshakes and clock skew are
explicit.

`status` uses responsive Lip Gloss tables for interface details and peer state.
Watch mode refreshes the view in place and exits with `q` or Ctrl-C. `wg` keeps
the traditional interface and peer listing. Example generation, validation,
service actions, stop, uninstall and STUN also use tables. Sync prints a one-line summary with the networks and peer count. No extra branded heading is added. Help retains Cobra's
standard layout, and `version` retains its original unboxed, gradient-colored logo.
Runtime diagnostics continue to use console logging; completion output remains
valid shell code.

Use `--color auto|always|never` on any command; automatic color respects `NO_COLOR`,
`TERM=dumb` and redirected output. Plain output keeps the readable layout without
ANSI styling. `--json` bypasses result styling. `wg` and `wg show` return the
public peer array; `status` returns the complete public status snapshot.

```sh
peerimeter-agent status --watch
peerimeter-agent status --watch --interval 5s
peerimeter-agent wg          # defaults to wg show
peerimeter-agent wg show --color never
peerimeter-agent status --watch --json
```

Cobra provides contextual `--help` and `completion bash|zsh|fish|powershell`.
Root help renders environment variables and resolved directory paths in TUI
tables; `peerimeter-agent info` shows the same tables (or JSON with `--json`).
This includes `PEERIMETER_ALLOW_INSECURE_DIRS`, which defaults to disabled.
Running `peerimeter-agent` without arguments prints the version banner first,
then the help, and checks GitHub Releases. When a newer stable release is
available, it shows a boxed update notice recommending
`peerimeter-agent self-update`. `peerimeter-agent check-update` runs the same
check explicitly and supports `--json` (`current_version`, `latest_version`,
`update_available`, and, when available, the release URL and `update_command`);
`--help` never makes a network request. The automatic check has a short timeout
and does not prevent help from appearing when GitHub is unavailable.
Commands live in separate files under `internal/cli` (`root.go`, `run.go`,
`version.go`, `service_*.go`, etc.). `version` prints the orbit/P ASCII logo and
human-readable build details, with terminal-aware pink/purple color. Use
`version --json` for automation, `--color never` for plain output or `--color
always` to force ANSI; automatic color respects `NO_COLOR` and pipes.

Runtime logs use concise console formatting by default: uppercase level,
message and `key=value` attributes, without timestamps. Daemon logs include an
RFC3339 timestamp and never use ANSI colors; successful daemon sync summaries
are logged at `INFO` with the same timestamped format. For example, `ERROR unknown error param1=test`. Other command levels
are colored when stderr is an interactive terminal. Set `PEERIMETER_LOG_FORMAT` to `text` for uncolored
console output or `json` for structured JSON logs. Console mode respects
`NO_COLOR` and does not emit ANSI codes when output is piped:

```sh
PEERIMETER_LOG_FORMAT=json peerimeter-agent run --config ./peer.yaml
PEERIMETER_LOG_FORMAT=text peerimeter-agent run --config ./peer.yaml
```

In PowerShell, set it for the current session with
`$env:PEERIMETER_LOG_FORMAT = 'json'` or `'text'` before starting the agent.

Static config loading errors include the file path and underlying operating system
or YAML decoding error. Add `--debug` to include concrete resource paths and
diagnostic details, along with the captured source stack trace. In daemon mode,
`--debug` also adds service response details to background sync and peer health
warnings:

```sh
peerimeter-agent validate-config --config ./peer-a.yaml --debug
```

Resource paths and stack traces are omitted by default. Duplicate peer endpoint
errors include the conflicting IP:port and peer indexes to identify the
collision. Other config values and private key contents remain excluded from
validation errors.

Command-line input errors distinguish unknown commands, unknown flags, and
unexpected positional arguments without echoing the supplied input. Managed
state read and metadata decode errors keep their normal messages concise; with
`--debug`, they include the affected path and a safe operation/reason category,
never credential contents or YAML values.

## Verification

### Local checks

```sh
make test
make lint
make build
```

### GitHub Actions

GitHub Actions runs native Go 1.27.4 build, vet, race/unit and offline CLI
checks on `ubuntu-24.04`, `macos-15`, `windows-2022`. The privileged integration
workflow runs the actual agent: two Linux agents in isolated namespaces, plus
macOS and Windows agents against an independent userspace WireGuard peer, with
real handshake/traffic, reload, shutdown/restart and native service tests.

The [reference peer and original backend probes](../tests/backendprobe/README.md)
remain separate from agent acceptance. Mixed-OS VM connectivity and
NAT/IP-change recovery require dedicated topology and remain unverified;
separate hosted jobs are not a LAN. No cross-compilation result is treated as
native connectivity proof. See the [shared project progress
tracker](https://github.com/peerimeter/.github/blob/main/docs/planning/progress.md)
for exact tested commits and limitations.

## STUN port probe

The standalone STUN command reports the UDP endpoint observed by a STUN server.
Pass a local port to bind it explicitly, or omit the port to let the operating
system select an available one:

```sh
peerimeter-agent stun
peerimeter-agent stun 51820
peerimeter-agent stun --server stun.l.google.com:19302 51820
```

By default, the command tries `stun.l.google.com:19302`, `stun1.l.google.com:19302`,
and `stun2.l.google.com:19302` in order, advancing when a server fails. The
`--server` option selects one server and disables fallback. The command prints
the bound local address and mapped public address in console format; pass
`--json` for machine-readable output. A STUN mapping alone does not establish
WireGuard connectivity or promise NAT traversal.

Command results default to readable console text, including example generation,
configuration validation, service actions, sync, stop and uninstall. The
console output for service start, stop and restart is a complete English
sentence. `--json` keeps the machine-readable state values. For
`run`, `--json` selects newline-delimited structured JSON runtime logs on stderr;
it does not change the agent's normal stdout output. `PEERIMETER_LOG_FORMAT`
controls diagnostic logs unless `--json` is supplied. Config files use YAML; the
local control protocol remains JSON.

STUN runs as a one-shot probe and prints its result table when complete. It does
not open an interactive progress screen; `stun --json` prints the same result as
machine-readable JSON.
