#!/usr/bin/env bash
# Connect two actual agents over Linux TUN devices using the userspace engine.
set -Eeuo pipefail
umask 077
[[ $(id -u) -eq 0 ]] || { echo 'Run the userspace agent integration test as root.' >&2; exit 1; }
[[ ${PEERIMETER_WG_ENGINE:-} == userspace ]] || { echo 'Set PEERIMETER_WG_ENGINE=userspace.' >&2; exit 1; }
agent=$(realpath "${AGENT:-${1:-./peerimeter-agent}}")
[[ -x "$agent" ]] || { echo 'AGENT must name the built executable.' >&2; exit 1; }
for dependency in ip ping python3 timeout; do command -v "$dependency" >/dev/null; done

work=$(mktemp -d /tmp/peerimeter-userspace.XXXXXXXX)
left="pm-us-left-$BASHPID"
right="pm-us-right-$BASHPID"
vleft="pmul$BASHPID"
vright="pmur$BASHPID"
left_pid=''
right_pid=''

terminate() {
  local pid=${1:-}
  [[ -n "$pid" ]] || return 0
  kill -TERM "$pid" 2>/dev/null || true
  for _ in {1..25}; do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.2
  done
  kill -KILL "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
}

cleanup() {
  local outcome=$?
  trap - EXIT INT TERM
  set +e
  if (( outcome != 0 )); then
    for log in "$work"/*.log; do
      [[ -f "$log" ]] || continue
      echo "Diagnostic: $(basename "$log")" >&2
      cat "$log" >&2
    done
  fi
  terminate "$left_pid"
  terminate "$right_pid"
  ip netns del "$left" 2>/dev/null
  ip netns del "$right" 2>/dev/null
  ip link del "$vleft" 2>/dev/null
  ip link del "$vright" 2>/dev/null
  rm -rf -- "$work"
  if ip netns list | awk '{print $1}' | grep -Fxq "$left" || ip netns list | awk '{print $1}' | grep -Fxq "$right" || [[ -e "$work" ]]; then
    echo 'Cleanup failed: a test namespace or credential directory remains.' >&2
    outcome=1
  fi
  echo 'Userspace Linux integration temporary namespace/key cleanup completed.'
  exit "$outcome"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

"$agent" generate-example --directory "$work/config"
python3 - "$work/config" <<'PY'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
for label, endpoint in [('a', '192.0.2.2:51821'), ('b', '192.0.2.1:51820')]:
    path = root / f'peer-{label}.yaml'
    text = path.read_text()
    text = text.replace('  name: example\n', '  name: userspace-ci\n', 1)
    text = text.replace(f'    endpoint: 127.0.0.1:{51821 if label == "a" else 51820}', f'    endpoint: {endpoint}', 1)
    path.write_text(text)
PY

ip netns add "$left"
ip netns add "$right"
ip link add "$vleft" type veth peer name "$vright"
ip link set "$vleft" netns "$left"
ip link set "$vright" netns "$right"
ip -n "$left" address add 192.0.2.1/30 dev "$vleft"
ip -n "$right" address add 192.0.2.2/30 dev "$vright"
ip -n "$left" link set lo up
ip -n "$right" link set lo up
ip -n "$left" link set "$vleft" up
ip -n "$right" link set "$vright" up

ip netns exec "$left" "$agent" run --config "$work/config/peer-a.yaml" --state-dir "$work/left-state" --config-dir "$work/left-config" --runtime-dir "$work/left-runtime" --manage-hosts=false >"$work/left.log" 2>&1 &
left_pid=$!
ip netns exec "$right" "$agent" run --config "$work/config/peer-b.yaml" --interface pm-userspace --state-dir "$work/right-state" --config-dir "$work/right-config" --runtime-dir "$work/right-runtime" --manage-hosts=false >"$work/right.log" 2>&1 &
right_pid=$!

wait_running() {
  local namespace=$1 runtime=$2 output=$3 deadline=$((SECONDS + 40))
  until timeout 12s ip netns exec "$namespace" "$agent" status --json --runtime-dir "$runtime" >"$output" 2>/dev/null; do
    (( SECONDS < deadline )) || { echo "Userspace agent did not start in $namespace." >&2; return 1; }
    sleep 0.3
  done
  python3 - "$output" <<'PY'
import json, sys
status = json.load(open(sys.argv[1]))
assert status['state'] == 'running' and len(status['peers']) == 1, 'Unexpected userspace agent status'
PY
}

wait_running "$left" "$work/left-runtime" "$work/left-status.json"
wait_running "$right" "$work/right-runtime" "$work/right-status.json"
for side in left right; do
  namespace=$left
  [[ $side == left ]] || namespace=$right
  python3 - "$work/$side-status.json" "$namespace" <<'PY'
import json, subprocess, sys
status = json.load(open(sys.argv[1]))
link = json.loads(subprocess.check_output([
    'ip', '-n', sys.argv[2], '-j', '-d', 'link', 'show', 'dev', status['interface_name']
]))[0]
assert link.get('linkinfo', {}).get('info_kind') == 'tun', 'Agent did not create a userspace TUN interface'
PY
done

wait_for_handshake() {
  local side=$1 namespace=$2 runtime=$3 output=$4 deadline=$((SECONDS + 40))
  while (( SECONDS < deadline )); do
    if timeout 5s ip netns exec "$namespace" "$agent" wg --json --runtime-dir "$runtime" >"$output" 2>/dev/null &&
      python3 - "$output" <<'PY'
import datetime, json, sys
try:
    peers = json.load(open(sys.argv[1]))
    peer = peers[0]
    handshake = datetime.datetime.fromisoformat(peer['last_handshake'].replace('Z', '+00:00'))
    age = (datetime.datetime.now(datetime.timezone.utc) - handshake).total_seconds()
    ready = 0 <= age < 120 and peer['received_bytes'] > 0 and peer['sent_bytes'] > 0
except (IndexError, KeyError, TypeError, ValueError):
    ready = False
sys.exit(0 if ready else 1)
PY
    then
      return 0
    fi
    sleep 0.5
  done
  echo "Userspace WireGuard handshake did not become active for $side." >&2
  cat "$output" >&2
  return 1
}

wait_for_handshake left "$left" "$work/left-runtime" "$work/left-peers.json"
wait_for_handshake right "$right" "$work/right-runtime" "$work/right-peers.json"

timeout 20s ip netns exec "$left" ping -n -q -c 3 -W 2 10.80.0.2
timeout 20s ip netns exec "$right" ping -n -q -c 3 -W 2 10.80.0.1

for side in left right; do
  namespace=$left
  runtime="$work/left-runtime"
  [[ $side == left ]] || { namespace=$right; runtime="$work/right-runtime"; }
  timeout 12s ip netns exec "$namespace" "$agent" wg --json --runtime-dir "$runtime" >"$work/$side-peers.json"
  python3 - "$work/$side-peers.json" <<'PY'
import datetime, json, sys
peers = json.load(open(sys.argv[1]))
assert len(peers) == 1
peer = peers[0]
handshake = datetime.datetime.fromisoformat(peer['last_handshake'].replace('Z', '+00:00'))
age = (datetime.datetime.now(datetime.timezone.utc) - handshake).total_seconds()
assert 0 <= age < 120, 'Userspace agents did not complete a fresh WireGuard handshake'
assert peer['received_bytes'] > 0 and peer['sent_bytes'] > 0, 'Userspace tunnel carried no bidirectional traffic'
PY
done

echo 'PASS: two actual Linux agents used PEERIMETER_WG_ENGINE=userspace, completed handshakes, and exchanged tunnel traffic.'
