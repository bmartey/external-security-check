#!/usr/bin/env bash
# Runs esc_check.sh against a local fake WordPress site and checks that it finds the planted problems.
set -u
cd "$(dirname "$0")/.."
PY=""; for c in python3 python; do "$c" -c "" 2>/dev/null && { PY="$c"; break; }; done
[ -n "$PY" ] || { echo "FAIL: Python not found"; exit 1; }
OUT="$(mktemp)"; PORTF="$(mktemp)"
"$PY" -u tests/fake_site.py > "$PORTF" & SRV=$!
trap 'kill $SRV 2>/dev/null; rm -f "$OUT" "$PORTF"' EXIT
for i in $(seq 50); do [ -s "$PORTF" ] && break; sleep 0.2; done
PORT="$(head -1 "$PORTF" | tr -d '\r')"
[ -n "$PORT" ] || { echo "FAIL: fake site did not start"; exit 1; }
bash esc_check.sh "127.0.0.1:$PORT" http > "$OUT" 2>&1
fail=0
expect() { grep -qF -- "$1" "$OUT" && echo "ok    $1" || { echo "FAIL  expected: $1"; fail=1; }; }
refuse() { grep -qF -- "$1" "$OUT" && { echo "FAIL  must not show: $1"; fail=1; } || echo "ok    not shown: $1"; }
expect "[ISSUE] Strict-Transport-Security missing"
expect "CSP allows 'unsafe-inline' scripts"
expect "[CHECK] CSP has no frame-ancestors"
expect "[ISSUE] X-XSS-Protection: 1; mode=block"
expect "[CHECK] cookie sid lacks: HttpOnly SameSite"
refuse "secretvalue123"
expect "[ISSUE] security.txt expired on 2020-01-01T00:00:00Z"
expect "Cross-Origin-Opener-Policy not set"
refuse "5. Email authentication DNS"
expect "[ISSUE] X-Powered-By discloses: PHP/7.4.3"
expect "[ISSUE] generator tag: WordPress 6.0"
expect "plugins named in page: demo-plugin"
expect "/readme.html is public"
expect "plugin demo-plugin readme.txt shows Stable tag: 1.2.3"
expect "?author=1 -> /author/dem***"
refuse "demoadmin"
expect "wp-login.php shows the login form"
expect "xmlrpc.php answers (system.multicall available"
expect "Legend: ISSUE"
if [ $fail = 0 ]; then echo "ALL PASS"; else echo "--- output ---"; cat "$OUT"; exit 1; fi
