#!/usr/bin/env bash
set -euo pipefail
python=${1:?python executable}
powershell=${2:?pwsh executable}
roadtools=${3:?ROADtools checkout}
aadinternals=${4:?patched AADInternals checkout}
pki=${5:?PKI directory}
profile=${6:?server profile}
failed=0
if [[ $profile != totp ]]; then
  "$python" tests/research-clients/roadtools_test.py "$roadtools" "$pki" "$profile" || failed=1
fi
"$powershell" -NoLogo -NoProfile -NonInteractive -File tests/research-clients/aadinternals_test.ps1 "$aadinternals" "$pki" "$profile" || failed=1
exit "$failed"
