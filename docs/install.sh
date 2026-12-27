#!/bin/sh
# Operator-invoked installer. Does not enroll, start services or change config.
set -eu
version=latest
uid=$(id -u)
if [ "$uid" -eq 0 ]; then
 install_dir=/usr/local/bin
 doc_dir=/usr/local/share/doc/peerimeter-agent
 data_dir=/var/lib/peerimeter-agent-install
 lock_dir=$data_dir
 if [ "$(uname -s)" = Darwin ]; then
  doc_dir=/usr/local/share/doc/peerimeter-agent
  data_dir='/Library/Application Support/Peerimeter Installer/State'
  lock_dir='/Library/Application Support/Peerimeter Installer/Locks'
 fi
else
 home=${HOME:?HOME must be set for a non-root installation}
 install_dir=$home/.local/bin
 doc_dir=${XDG_DATA_HOME:-$home/.local/share}/doc/peerimeter-agent
 data_dir=${XDG_STATE_HOME:-$home/.local/state}/peerimeter-agent
 lock_dir=$data_dir
fi
default_install_dir=$install_dir
binary=
notices=
expected=
notices_expected=
doc_dir_set=0
data_dir_set=0
lock_dir_set=0
skip_configure=0
usage() { echo 'Usage: install.sh [--version <tag|latest>] [--install-dir <path>] [--doc-dir <path>] [--data-dir <path>] [--lock-dir <path>] [--skip-configure] [--binary <local-file> --sha256 <digest> --notices <local-file> --notices-sha256 <digest>]' >&2; exit 1; }
while [ "$#" -gt 0 ]; do
 case "$1" in
  --version) [ "$#" -ge 2 ] || usage; version=$2; shift 2;;
  --install-dir) [ "$#" -ge 2 ] || usage; install_dir=$2; shift 2;;
  --doc-dir) [ "$#" -ge 2 ] || usage; doc_dir=$2; doc_dir_set=1; shift 2;;
  --data-dir) [ "$#" -ge 2 ] || usage; data_dir=$2; data_dir_set=1; shift 2;;
  --lock-dir) [ "$#" -ge 2 ] || usage; lock_dir=$2; lock_dir_set=1; shift 2;;
  --skip-configure) skip_configure=1; shift;;
  --binary) [ "$#" -ge 2 ] || usage; binary=$2; shift 2;;
  --notices) [ "$#" -ge 2 ] || usage; notices=$2; shift 2;;
  --sha256) [ "$#" -ge 2 ] || usage; expected=$2; shift 2;;
  --notices-sha256) [ "$#" -ge 2 ] || usage; notices_expected=$2; shift 2;;
  *) usage;;
 esac
done
# Treat a trailing separator as the same installation path. Keep filesystem
# root intact, where stripping '/' would produce an empty path.
while [ "$install_dir" != / ] && [ "${install_dir%/}" != "$install_dir" ]; do install_dir=${install_dir%/}; done
if [ "$install_dir" != "$default_install_dir" ]; then
 resource_root=${install_dir}.peerimeter
 [ "$doc_dir_set" -eq 1 ] || doc_dir=$resource_root/doc
 [ "$data_dir_set" -eq 1 ] || data_dir=$resource_root/data
 [ "$lock_dir_set" -eq 1 ] || lock_dir=$resource_root/locks
fi
for path in "$install_dir" "$doc_dir" "$data_dir" "$lock_dir"; do
 case "$path" in /*) ;; *) echo 'Installation resource directories must be absolute.' >&2; exit 1;; esac
done
case "$(uname -s)" in Linux) os=linux;; Darwin) os=darwin;; *) echo 'Unsupported OS; use install.ps1 on Windows.' >&2; exit 1;; esac
case "$(uname -m)" in x86_64|amd64) arch=amd64;; aarch64|arm64) arch=arm64;; *) echo 'Unsupported CPU architecture.' >&2; exit 1;; esac
progress() { printf 'Peerimeter installer: %s\n' "$1" >&2; }
progress "Preparing installation for $os/$arch."
work=$(mktemp -d)
staged=
staged_notice=
staged_alias=
changed=0
completed=0
old_binary=0
old_notice=0
old_alias=0
rollback_failed=0
rollback_file() {
 target=$1
 original=$2
 existed=$3
 if [ "$existed" -eq 1 ]; then
  restore=$(mktemp "$install_dir/.peerimeter-restore.XXXXXX") || return 1
  cp -p "$original" "$restore" && mv -f "$restore" "$target" || { rm -f "$restore"; return 1; }
 else
  rm -f "$target" || return 1
 fi
}
cleanup() {
 status=$?
 if [ "$changed" -eq 1 ] && [ "$completed" -eq 0 ]; then
  rollback_file "$install_dir/peerimeter-agent" "$work/original-agent" "$old_binary" || { echo 'Installer rollback could not restore the previous executable.' >&2; status=1; rollback_failed=1; }
  rollback_file "$doc_dir/peerimeter-agent.NOTICES.txt" "$work/original-notices" "$old_notice" || { echo 'Installer rollback could not restore the previous notice file.' >&2; status=1; rollback_failed=1; }
  rm -f "$install_dir/pma"
  if [ "$old_alias" -eq 1 ]; then ln -s peerimeter-agent "$install_dir/pma" || { echo 'Installer rollback could not restore the previous pma alias.' >&2; status=1; rollback_failed=1; }; fi
 fi
 if [ "$rollback_failed" -eq 0 ]; then rm -rf "$work"; else printf 'Previous package backups retained for recovery: %s\n' "$work" >&2; fi
 if [ -n "$staged" ]; then rm -f "$staged"; fi
 if [ -n "$staged_notice" ]; then rm -f "$staged_notice"; fi
 if [ -n "$staged_alias" ]; then rm -f "$staged_alias"; fi
 trap - EXIT
 exit "$status"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi; }
if [ -z "$binary" ]; then
 progress 'Resolving release version and downloading package files.'
 command -v curl >/dev/null 2>&1 || { echo 'curl is required for release downloads.' >&2; exit 1; }
 repo=https://github.com/peerimeter/peerimeter-agent
 if [ "$version" = latest ]; then
  resolved=$(curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --max-time 60 -o /dev/null -w '%{url_effective}' "$repo/releases/latest") || { echo 'Cannot resolve the latest release; check connectivity and whether a release has been published.' >&2; exit 1; }
  version=${resolved##*/}
 fi
 case "$version" in v*) ;; *) version=v$version;; esac
 # Only release tags; reject traversal, option injection and ambiguous paths.
 printf '%s\n' "$version" | LC_ALL=C grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$' || { echo 'Invalid release version.' >&2; exit 1; }
 case "$arch" in amd64) asset_arch=x86_64;; arm64) asset_arch=aarch64;; esac
 asset=peerimeter-agent-${os}-${asset_arch}
 notices_asset=$asset.NOTICES.txt
 binary=$work/peerimeter-agent
 notices=$work/peerimeter-agent.NOTICES.txt
 curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --max-time 120 "$repo/releases/download/$version/$asset" -o "$binary" || { echo "Cannot download release $version for $os/$arch; check the release tag and available assets." >&2; exit 1; }
 curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --max-time 60 "$repo/releases/download/$version/$notices_asset" -o "$notices" || { echo 'Cannot download release notices.' >&2; exit 1; }
 curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --max-time 60 "$repo/releases/download/$version/SHA256SUMS" -o "$work/SHA256SUMS" || { echo 'Cannot download release checksums.' >&2; exit 1; }
 expected=$(awk -v name="$asset" '$2==name {print $1}' "$work/SHA256SUMS")
 notices_expected=$(awk -v name="$notices_asset" '$2==name {print $1}' "$work/SHA256SUMS")
fi
progress 'Verifying binary and notices checksums.'
for digest in "$expected" "$notices_expected"; do
 case "$digest" in ''|*[!0-9a-fA-F]*) echo 'A SHA-256 digest is required for both binary and notices.' >&2; exit 1;; esac
 [ "${#digest}" -eq 64 ] || { echo 'A SHA-256 digest is required for both binary and notices.' >&2; exit 1; }
done
[ -f "$binary" ] && [ ! -L "$binary" ] && [ -f "$notices" ] && [ ! -L "$notices" ] || { echo 'Binary and notices must be regular files.' >&2; exit 1; }
[ "$(printf '%s' "$expected" | tr 'A-F' 'a-f')" = "$(sha256 "$binary")" ] || { echo 'Binary checksum verification failed.' >&2; exit 1; }
[ "$(printf '%s' "$notices_expected" | tr 'A-F' 'a-f')" = "$(sha256 "$notices")" ] || { echo 'Notice checksum verification failed.' >&2; exit 1; }
progress "Preparing installation directories under $install_dir."
# XDG installs commonly run with umask 0002. Without overriding it, mkdir -p
# creates managed resource directories as 0775 and registration rejects them.
# Preflight every existing managed destination directory before creating
# directories or replacing files. Registration repeats the full ownership,
# ACL and ancestor checks after creation.
for path in "$install_dir" "$doc_dir" "$data_dir" "$lock_dir"; do
  if [ -d "$path" ] && find "$path" -prune \( -perm -g+w -o -perm -o+w \) -print | grep -q .; then
    echo "Unsafe installation directory permissions: $path (remove group/other write access)." >&2
    exit 1
  fi
done
umask 022
mkdir -p "$install_dir" "$doc_dir" "$data_dir" "$lock_dir" || { echo 'Cannot create destination; choose a writable directory or run with sudo.' >&2; exit 1; }
[ ! -d "$install_dir/peerimeter-agent" ] || { echo 'Binary destination is a directory.' >&2; exit 1; }
[ ! -d "$doc_dir/peerimeter-agent.NOTICES.txt" ] || { echo 'Notice destination is a directory.' >&2; exit 1; }
[ ! -e "$install_dir/pma" ] && [ ! -L "$install_dir/pma" ] || {
 if [ -L "$install_dir/pma" ]; then
  [ "$(readlink "$install_dir/pma")" = peerimeter-agent ] || { echo 'pma destination already exists and is not the Peerimeter alias.' >&2; exit 1; }
 else
  [ -f "$install_dir/pma" ] && [ "$(sha256 "$install_dir/pma")" = "$(sha256 "$install_dir/peerimeter-agent")" ] || { echo 'pma destination already exists and is not the Peerimeter alias.' >&2; exit 1; }
 fi
 old_alias=1
}
# Preserve existing ordinary package members before any replacement. Never
# dereference a pre-existing link into another application's files.
for destination in "$install_dir/peerimeter-agent" "$doc_dir/peerimeter-agent.NOTICES.txt"; do
 [ ! -L "$destination" ] || { echo 'Installed package members must not be symbolic links.' >&2; exit 1; }
 [ ! -e "$destination" ] || [ -f "$destination" ] || { echo 'Installed package member is not a regular file.' >&2; exit 1; }
done
if [ -f "$install_dir/peerimeter-agent" ]; then cp -p "$install_dir/peerimeter-agent" "$work/original-agent"; old_binary=1; fi
if [ -f "$doc_dir/peerimeter-agent.NOTICES.txt" ]; then cp -p "$doc_dir/peerimeter-agent.NOTICES.txt" "$work/original-notices"; old_notice=1; fi
staged=$(mktemp "$install_dir/.XXXXXX")
staged_notice=$(mktemp "$doc_dir/.peerimeter-notices.XXXXXX")
progress "Installing binary and notices to $install_dir."
install -m 0755 "$binary" "$staged"
# Notices precede the atomic executable replacement; no config or keys are touched.
install -m 0644 "$notices" "$staged_notice"
changed=1
mv -f "$staged_notice" "$doc_dir/peerimeter-agent.NOTICES.txt"
staged_notice=
mv -f "$staged" "$install_dir/peerimeter-agent"
staged=
staged_alias=$(mktemp "$install_dir/.pma.XXXXXX")
rm -f "$staged_alias"
ln -s peerimeter-agent "$staged_alias"
mv -f "$staged_alias" "$install_dir/pma"
staged_alias=
installed_version=$("$install_dir/peerimeter-agent" version --json | sed -n 's/.*"version":"\([^"]*\)".*/\1/p')
[ -n "$installed_version" ] || { echo 'Cannot determine installed agent version.' >&2; exit 1; }
progress 'Registering protected installation inventory.'
# The installed binary writes the protected inventory using the same audited
# ownership/path rules as full uninstall. Source configs and keys are not claimed.
"$install_dir/peerimeter-agent" register-installation --install-dir "$install_dir" --doc-dir "$doc_dir" --data-dir "$data_dir" --lock-dir "$lock_dir" >/dev/null
inventory_found=0
for inventory_path in "$data_dir/.install.yaml" "$data_dir/.peerimeter-agent.install.yaml" "$data_dir/.peerimeter-agent.install.json"; do
  if [ -e "$inventory_path" ] || [ -L "$inventory_path" ]; then
    [ -f "$inventory_path" ] && [ ! -L "$inventory_path" ] || { echo 'Installation inventory registration failed.' >&2; exit 1; }
    inventory_found=1
  fi
done
[ "$inventory_found" -eq 1 ] || { echo 'Installation inventory registration failed.' >&2; exit 1; }
for reference_path in "$install_dir/.install.ref" "$install_dir/.peerimeter-agent.install.ref"; do
  [ ! -e "$reference_path" ] && [ ! -L "$reference_path" ] || { [ -f "$reference_path" ] && [ ! -L "$reference_path" ]; } || { echo 'Installation reference is invalid.' >&2; exit 1; }
done
completed=1
service_restarted=0
if [ "$old_binary" -eq 1 ] && [ "$(id -u)" -eq 0 ]; then
  service_status=$("$install_dir/peerimeter-agent" service status --json 2>/dev/null || true)
  case "$service_status" in
    *'"service_installed":true'*'"service_running":true'*|*'"service_running":true'*'"service_installed":true'*)
      progress 'Restarting running Peerimeter Agent service.'
      "$install_dir/peerimeter-agent" service stop >/dev/null
      "$install_dir/peerimeter-agent" service start >/dev/null
      service_restarted=1
      ;;
  esac
fi
printf 'Installation directories:\n  Install: %s\n  Documentation: %s\n  State: %s\n  Locks: %s\n' "$install_dir" "$doc_dir" "$data_dir" "$lock_dir"
if [ "$service_restarted" -eq 1 ]; then
  printf 'Installed Peerimeter Agent %s to %s/peerimeter-agent (%s/%s) and restarted the running service.\n' "$installed_version" "$install_dir" "$os" "$arch"
else
  printf 'Installed Peerimeter Agent %s to %s/peerimeter-agent (%s/%s). Run "peerimeter-agent configure" to set up the service and join a network.\n' "$installed_version" "$install_dir" "$os" "$arch"
  if [ "$skip_configure" -eq 0 ] && [ "$old_binary" -eq 0 ]; then
    if [ -t 0 ] && [ -t 1 ]; then
      progress 'Starting interactive configuration.'
      "$install_dir/peerimeter-agent" configure
    elif [ -t 1 ] && [ -r /dev/tty ] && [ -w /dev/tty ]; then
      progress 'Starting interactive configuration.'
      "$install_dir/peerimeter-agent" configure </dev/tty >/dev/tty 2>&1
    fi
  fi
fi
