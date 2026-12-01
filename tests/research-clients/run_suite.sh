#!/usr/bin/env bash
set -euo pipefail
binary=$(realpath "${1:?server binary}")
python=$(realpath -s "${2:?Python executable}")
powershell=$(realpath "${3:?pwsh executable}")
roadtools=$(realpath "${4:?ROADtools checkout}")
aadinternals=$(realpath "${5:?patched AADInternals checkout}")
reports=${INTEROP_REPORT_DIR:?report directory required}
failed=0
for profile in rejections totp; do
  if ! INTEROP_REPORT_DIR="$reports/$profile" timeout 240 tests/interop/run.sh \
      "$binary" "$profile" tests/research-clients/run_clients.sh \
      "$python" "$powershell" "$roadtools" "$aadinternals"; then
    failed=1
  fi
done
exit "$failed"
