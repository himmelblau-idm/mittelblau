#!/usr/bin/env bash
set -euo pipefail
binary=${1:?usage: run_all.sh /path/to/mittelblau-client-interop}
failed=0
outcomes=$(mktemp)
trap 'rm -f "$outcomes"' EXIT
for scenario in authenticator ngc totp password password-change tap tap-stepup sms telephony voice voice-mobile voice-alternate voice-denied fido device broker rejections; do
  echo "Running libhimmelblau → Mittelblau: $scenario"
  if timeout 240s "$(dirname "$0")/run.sh" "$binary" "$scenario"; then
    printf '{"scenario":"%s","passed":true}\n' "$scenario" >> "$outcomes"
  else
    echo "FAILED: $scenario" >&2
    printf '{"scenario":"%s","passed":false}\n' "$scenario" >> "$outcomes"
    failed=1
  fi
done
if [[ -n ${INTEROP_REPORT_DIR:-} ]]; then
  mkdir -p "$INTEROP_REPORT_DIR"
  python3 - "$outcomes" "$INTEROP_REPORT_DIR/scenario-outcomes.json" <<'PYOUT'
import json,sys
from pathlib import Path
Path(sys.argv[2]).write_text(json.dumps([json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()], indent=2)+'\n')
PYOUT
fi
exit "$failed"
