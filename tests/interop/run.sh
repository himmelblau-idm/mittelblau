#!/usr/bin/env bash
# Only run inside a disposable CI runner/container: this temporarily installs a
# test CA and maps Microsoft's login hostname to loopback for an unmodified client.
set -euo pipefail
if [[ ${CI:-} != true && ${MITTELBLAU_DISPOSABLE_ENVIRONMENT:-} != 1 ]]; then
  echo 'Run in a disposable container with MITTELBLAU_DISPOSABLE_ENVIRONMENT=1.' >&2
  exit 1
fi
[[ $(id -u) == 0 ]] || { echo 'Root is required inside the disposable runner.' >&2; exit 1; }
binary=$(realpath "${1:?usage: run.sh /path/to/mittelblau-client-interop}")
fixture=$(mktemp -d)
scenario=${2:-totp}
report_dir=${INTEROP_REPORT_DIR:-}
server_pid=
cp /etc/hosts "$fixture/hosts"
if command -v update-ca-trust >/dev/null; then
  anchor=/etc/pki/ca-trust/source/anchors/mittelblau-interop.crt
  trust=(update-ca-trust)
else
  anchor=/usr/local/share/ca-certificates/mittelblau-interop.crt
  trust=(update-ca-certificates)
fi
cleanup() {
  if [[ -n $server_pid ]]; then kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; fi
  cat "$fixture/hosts" > /etc/hosts
  rm -f "$anchor"
  "${trust[@]}" >/dev/null 2>&1 || true
  if [[ -n $report_dir && -f $fixture/pki/requests.jsonl ]]; then mkdir -p "$report_dir"; cp "$fixture/pki/requests.jsonl" "$report_dir/$scenario.jsonl"; fi
  if [[ -n $report_dir ]]; then
    for report in roadtools-outcomes.json aadinternals-outcomes.json; do
      if [[ -f $fixture/pki/$report ]]; then mkdir -p "$report_dir"; cp "$fixture/pki/$report" "$report_dir/$report"; fi
    done
  fi
  rm -rf "$fixture"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
"$binary" init "$fixture/pki"
cp "$fixture/pki/ca.pem" "$anchor"
"${trust[@]}" >/dev/null
printf '\n127.0.0.1 login.microsoftonline.com enterpriseregistration.windows.net graph.microsoft.com odc.officeapps.live.com\n' >> /etc/hosts
export NO_PROXY='*' no_proxy='*'
"$binary" server "$fixture/pki" "$scenario" > "$fixture/server.log" 2>&1 &
server_pid=$!
ready=false
for ((attempt=0; attempt<100; attempt++)); do
  if curl --silent --fail --header "x-mittelblau-driver: fixture" --cacert "$fixture/pki/ca.pem" https://login.microsoftonline.com/ >/dev/null; then ready=true; break; fi
  if ! kill -0 "$server_pid" 2>/dev/null; then break; fi
  sleep 0.2
done
if [[ $ready != true ]]; then cat "$fixture/server.log" >&2; exit 1; fi
if (( $# > 2 )); then
  shift 2
  if ! "$@" "$fixture/pki" "$scenario"; then cat "$fixture/server.log" >&2; exit 1; fi
else
  if ! "$binary" client "$fixture/pki" "$scenario"; then cat "$fixture/server.log" >&2; exit 1; fi
fi
