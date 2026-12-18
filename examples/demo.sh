#!/usr/bin/env bash
# End-to-end demo over a fictitious project. Reads files only: it imports no
# Python, runs no agent and makes no network call.
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=${BIN:-bin}
OUT=$(mktemp)
trap 'rm -f "$OUT"' EXIT

"$BIN/pydantic-ai-advisory-check" -catalog
echo
"$BIN/pydantic-ai-advisory-check" examples/app | tee "$OUT"

grep -q "uv.lock .*pydantic-ai-slim .*2.79.0 .*vulnerable .*GHSA-h696-j8vf-685g" "$OUT"
grep -q "uv.lock .*pydantic-ai-harness .*0.78.2 .*vulnerable .*GHSA-7rc6-jpf2-2wcw" "$OUT"
grep -q "worker-requirements.txt .*pydantic-ai-slim .*2.80.0 .*ok" "$OUT"
grep -q "chat.py:13 .*mcp-apps-hook .*GHSA-h696-j8vf-685g .*affected" "$OUT"
grep -q "chat.py:21 .*mcp-url-no-id .*GHSA-mgmv-r532-pg36 .*patched or not pinned" "$OUT"
grep -q "chat.py:.*client-history-google .*GHSA-hhg5-78fg-8wp7 .*affected" "$OUT"
if grep -q "tasks.py" "$OUT"; then echo "tasks.py has an explicit id and no UI adapter: no hint expected"; exit 1; fi

set +e
"$BIN/pydantic-ai-advisory-check" -ci examples/app >/dev/null
code=$?
"$BIN/pydantic-ai-advisory-check" -ci examples/app/worker-requirements.txt >/dev/null
ok=$?
set -e
if [ "$code" != 2 ]; then echo "expected exit 2 in -ci mode, got $code"; exit 1; fi
if [ "$ok" != 0 ]; then echo "expected exit 0 for the patched file, got $ok"; exit 1; fi

echo
echo "demo OK: 2.79.0 and harness 0.78.2 flagged, 2.80.0 ok, hook and UI adapter located, -ci exits 2"
