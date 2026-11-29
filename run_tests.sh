#!/usr/bin/env bash
# Runs every test suite. The browser test is skipped if Playwright isn't installed.
set -e
cd "$(dirname "$0")"

echo "== Python: crypto core + API =="
python3 -m unittest test_blindsig server.test_api server.test_db attacks.test_attacks

echo; echo "== JavaScript: crypto vs Python vectors + live end-to-end =="
python3 frontend_tests/make_vectors.py
node --test frontend_tests/*.test.mjs

if python3 -c "import playwright" 2>/dev/null; then
  echo; echo "== Real browser (Playwright) =="
  export BLINDSIG_DEV=1 BLINDSIG_KEY_BITS=2048 PORT=5058 BLINDSIG_DATA_DIR="$(mktemp -d)" BLINDSIG_INVITE_CODE=class-2026
  python3 run.py >/dev/null 2>&1 &
  SRV=$!
  trap 'kill $SRV 2>/dev/null' EXIT
  for _ in $(seq 1 40); do curl -s "http://127.0.0.1:$PORT/api/health" >/dev/null && break; sleep 0.5; done
  python3 frontend_tests/ui_browser.py "http://127.0.0.1:$PORT"
else
  echo; echo "(skipping browser test: pip install playwright && playwright install chromium)"
fi
echo; echo "ALL TESTS PASSED"
