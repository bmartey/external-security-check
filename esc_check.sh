#!/usr/bin/env bash
# ESC - External Security Check (read-only) for a website domain or IP.
# Usage: bash esc_check.sh <domain-or-ip> [https|http]
# Only normal public requests: no logins, no password attempts, no fuzzing, no load.
# Usernames found are masked. Results go to stdout; nothing is stored.
set -u
T="${1:?usage: esc_check.sh <domain-or-ip> [https|http]}"
T="${T#http://}"; T="${T#https://}"; T="${T%%/*}"
SCHEME="${2:-https}"
B="$SCHEME://$T"
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130 Safari/537.36"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
HOST="${T%%:*}"   # without a :port
IS_IP=0; [[ "$HOST" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ || "$HOST" = localhost ]] && IS_IP=1
c() { curl -s -k -m 25 -A "$UA" "$@"; }
code() { c -o "$TMP/body" -w "%{http_code}" "$@"; }
say() { printf '%s\n' "$*"; }
flag() { printf '  [%s] %s\n' "$1" "$2"; }   # OK / ISSUE / INFO / CHECK

say "ESC - External Security Check: $B   ($(date -u '+%Y-%m-%d %H:%M UTC'))"

# ── 1. TLS certificate ───────────────────────────────────────────────────
say ""; say "1. TLS certificate"
if [ "$SCHEME" = https ] && command -v openssl >/dev/null; then
  CERT="$(echo | openssl s_client -connect "$T:443" -servername "$T" 2>/dev/null | openssl x509 -noout -subject -issuer -enddate 2>/dev/null)"
  if [ -n "$CERT" ]; then
    END="$(echo "$CERT" | sed -n 's/^notAfter=//p')"
    DAYS=$(( ( $(date -d "$END" +%s) - $(date +%s) ) / 86400 ))
    flag "$([ $DAYS -gt 30 ] && echo OK || echo ISSUE)" "expires $END ($DAYS days); $(echo "$CERT" | sed -n 's/^issuer=//p' | sed 's/.*CN *= *//')"
  else flag ISSUE "no certificate read on port 443"; fi
else flag INFO "skipped (http or no openssl)"; fi

# ── 1b. TLS versions and quantum readiness (PQC) ────────────────────────
# Normal handshakes only. Post-quantum readiness follows NIST FIPS 203 (ML-KEM) and the IETF hybrid key exchange drafts.
say ""; say "1b. TLS versions and quantum readiness"
if [ "$SCHEME" = https ] && command -v openssl >/dev/null; then
  hs() { echo | timeout 20 openssl s_client -connect "$T:443" -servername "$T" "$@" 2>&1; }
  OV="$(openssl version | awk '{print $2}')"
  TLS13=0; if hs -tls1_3 | grep -qE "^New, TLSv1\.3, Cipher is [A-Z0-9]"; then TLS13=1; flag OK "TLS 1.3 supported"; else flag ISSUE "TLS 1.3 not supported (TLS 1.2 only; needed for post-quantum key exchange)"; fi
  for v in tls1 tls1_1; do
    N="TLS 1.0"; [ "$v" = tls1_1 ] && N="TLS 1.1"
    if hs -"$v" -cipher 'DEFAULT:@SECLEVEL=0' | grep -qE "^New, TLSv1(\.0|\.1)?, Cipher is [A-Z0-9]"; then
      flag ISSUE "$N accepted: switch it off"
    else flag OK "$N refused"; fi
  done
  case "$OV" in 3.[5-9]*|[4-9].*)
    PQ="$(hs -tls1_3 -groups X25519MLKEM768)"
    if echo "$PQ" | grep -qiE "group: *X25519MLKEM768|Server Temp Key: *X25519MLKEM768"; then
      flag OK "hybrid post-quantum key exchange (X25519MLKEM768) supported"
    elif [ "$TLS13" = 0 ]; then
      flag ISSUE "no post-quantum key exchange (needs TLS 1.3 first)"
    else
      G="$(hs -tls1_3 | grep -iE 'Negotiated TLS1.3 group|Peer Temp Key|Server Temp Key' | head -1 | sed 's/.*: *//; s/,.*//')"
      flag ISSUE "no post-quantum key exchange (X25519MLKEM768); server picks ${G:-unknown}. Enable it at the proxy (nginx with OpenSSL 3.5+, Traefik on Go 1.24+)"
    fi
    if hs -tls1_3 -groups SecP384r1MLKEM1024 | grep -qiE "group: *SecP384r1MLKEM1024"; then flag INFO "also supports SecP384r1MLKEM1024 (CNSA 2.0 level)"; fi ;;
  *) flag CHECK "local OpenSSL $OV cannot test post-quantum key exchange (needs 3.5+)";;
  esac
  K="$(hs | openssl x509 -noout -text 2>/dev/null | grep -E 'Public Key Algorithm|Public-Key|Signature Algorithm' | head -3 | sed 's/^ *//' | tr '\n' ';')"
  BITS="$(echo "$K" | grep -oE '[0-9]+ bit' | head -1 | grep -oE '[0-9]+')"
  if echo "$K" | grep -qi rsaEncryption && [ "${BITS:-0}" -lt 2048 ]; then flag ISSUE "certificate key RSA ${BITS:-?} bit (below 2048)"
  elif echo "$K" | grep -qiE "ML-DSA|mldsa"; then flag OK "certificate key is post-quantum (ML-DSA)"
  else flag INFO "certificate key: $(echo "$K" | sed 's/Public Key Algorithm: //; s/;$//') - quantum-vulnerable like all public certificates today (grade: Plan; prefer RSA-3072 or P-384 at renewal)"; fi
else flag INFO "skipped (http or no openssl)"; fi

# ── 1c. Certificate trust, lifetime and TLS 1.2 ciphers ─────────────────
# Standards: CA/Browser Forum Baseline Requirements (ballot SC-081), Mozilla server-side TLS, NIST SP 800-52 Rev. 2
say ""; say "1c. Certificate trust, lifetime and TLS 1.2 ciphers"
if [ "$SCHEME" = https ] && command -v openssl >/dev/null; then
  curl -s -o /dev/null -m 25 -A "$UA" "https://$T/"; rc=$?
  case $rc in
    0)  flag OK "certificate trusted: full chain and the name matches";;
    51) flag ISSUE "certificate name does not match $T";;
    60) flag ISSUE "certificate not trusted: incomplete chain, self-signed, expired or a private CA (a private CA is fine for internal apps)";;
    *)  flag CHECK "certificate trust not checked (curl exit $rc)";;
  esac
  DATES="$(echo | openssl s_client -connect "$T:443" -servername "$T" 2>/dev/null | openssl x509 -noout -startdate -enddate 2>/dev/null)"
  NB="$(echo "$DATES" | sed -n 's/^notBefore=//p')"; NA="$(echo "$DATES" | sed -n 's/^notAfter=//p')"
  if [ -n "$NB" ] && [ -n "$NA" ]; then
    LIFE=$(( ( $(date -d "$NA" +%s) - $(date -d "$NB" +%s) ) / 86400 ))
    if [ $LIFE -gt 398 ]; then flag ISSUE "certificate lifetime $LIFE days: browsers refuse public certificates over 398 days (CA/Browser Forum)"
    elif [ $LIFE -gt 200 ]; then flag INFO "certificate lifetime $LIFE days: new public certificates are limited to 200 days from 15 Mar 2026, 100 days from 2027 and 47 days from 2029 (CA/Browser Forum SC-081); make renewal automatic"
    else flag OK "certificate lifetime $LIFE days (CA/Browser Forum SC-081 limit; keep renewal automatic)"; fi
  fi
  ok12() { hs -tls1_2 -cipher "$1" | grep -qE "^New, TLSv1\.2, Cipher is [A-Z0-9]"; }
  if ok12 'ALL:@SECLEVEL=0'; then
    ok12 'kRSA:@SECLEVEL=0' && flag ISSUE "TLS 1.2 accepts RSA key exchange: no forward secrecy (NIST SP 800-52r2, Mozilla: ECDHE only)" || flag OK "TLS 1.2 refuses RSA key exchange (forward secrecy only)"
    if [ -n "$(openssl ciphers '3DES:RC4:@SECLEVEL=0' 2>/dev/null)" ]; then
      ok12 '3DES:RC4:@SECLEVEL=0' && flag ISSUE "TLS 1.2 accepts 3DES or RC4 (broken ciphers)" || flag OK "TLS 1.2 refuses 3DES and RC4"
    else flag INFO "3DES and RC4 not testable: the local OpenSSL has none"; fi
    ok12 'ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM' || flag ISSUE "TLS 1.2 offers no AES-GCM or ChaCha20 cipher with forward secrecy"
    ok12 'ALL:!AESGCM:!CHACHA20:!AESCCM:!aNULL:@SECLEVEL=0' && flag CHECK "TLS 1.2 still accepts CBC ciphers (Mozilla intermediate profile: AES-GCM and ChaCha20 only); remove them unless very old clients need them" || flag OK "TLS 1.2 refuses CBC ciphers"
  else flag INFO "TLS 1.2 not offered (TLS 1.3 only)"; fi
else flag INFO "skipped (http or no openssl)"; fi

# ── 2. Security headers ─────────────────────────────────────────────────
say ""; say "2. Security headers (home page)"
c -D "$TMP/h" -o "$TMP/home" "$B/" >/dev/null
H="$(tr -d '\r' < "$TMP/h")"
for h in Strict-Transport-Security Content-Security-Policy X-Frame-Options X-Content-Type-Options Referrer-Policy Permissions-Policy; do
  v="$(echo "$H" | grep -i "^$h:" | head -1 | cut -d: -f2- | cut -c1-90)"
  if [ -n "$v" ]; then flag OK "$h:$v"
  elif [ "$h" = Content-Security-Policy ] && echo "$H" | grep -qi '^Content-Security-Policy-Report-Only:'; then flag INFO "CSP in report-only mode (not yet enforced)"
  else flag ISSUE "$h missing"; fi
done
for h in Server X-Powered-By X-AspNet-Version X-Generator; do
  v="$(echo "$H" | grep -i "^$h:" | head -1 | cut -d: -f2- | xargs)"
  [ -n "$v" ] && { [[ "$v" =~ [0-9] ]] && flag ISSUE "$h discloses: $v" || flag INFO "$h: $v"; }
done

# ── 2b. Header quality ──────────────────────────────────────────────────
# Standards: OWASP Secure Headers Project, OWASP ASVS 5.0 (V3), W3C CSP Level 3, RFC 6797 (HSTS)
say ""; say "2b. Header quality"
hv() { echo "$H" | grep -i "^$1:" | head -1 | cut -d: -f2- | sed 's/^ *//'; }
HS="$(hv Strict-Transport-Security)"
if [ -n "$HS" ]; then
  MA="$(echo "$HS" | grep -oiE 'max-age=[0-9]+' | cut -d= -f2)"
  [ "${MA:-0}" -ge 31536000 ] && flag OK "HSTS max-age $MA (1 year or more)" || flag ISSUE "HSTS max-age ${MA:-missing} is under 1 year (31536000) (OWASP)"
  echo "$HS" | grep -qi includesubdomains && flag OK "HSTS includeSubDomains" || flag CHECK "HSTS has no includeSubDomains: add it once every subdomain has HTTPS"
  echo "$HS" | grep -qi preload && flag INFO "HSTS asks for preload: confirm the status at hstspreload.org"
fi
CSP="$(hv Content-Security-Policy)"
if [ -n "$CSP" ]; then
  cd_() { echo "$CSP" | tr ';' '\n' | sed 's/^ *//' | grep -i "^$1\( \|$\)" | head -1; }
  SRC="$(cd_ script-src)"; [ -z "$SRC" ] && SRC="$(cd_ default-src)"
  if [ -z "$SRC" ]; then flag ISSUE "CSP has no script-src or default-src, so scripts are not limited"
  else
    echo "$SRC" | grep -q "'unsafe-inline'" && ! echo "$SRC" | grep -qE "'nonce-|'sha(256|384|512)-|'strict-dynamic'" && flag ISSUE "CSP allows 'unsafe-inline' scripts: use nonces or hashes (OWASP, CSP Level 3)"
    echo "$SRC" | grep -q "'unsafe-eval'" && flag ISSUE "CSP allows 'unsafe-eval'"
    echo " $SRC " | grep -qE " (\*|https?:|data:) " && flag ISSUE "CSP lets scripts load from any site (*, https: or data:)"
  fi
  [ -z "$(cd_ frame-ancestors)" ] && flag CHECK "CSP has no frame-ancestors (X-Frame-Options covers older browsers only)"
  [ -z "$(cd_ object-src)" ] && ! cd_ default-src | grep -q "'none'" && flag CHECK "CSP has no object-src 'none'"
  [ -z "$(cd_ base-uri)" ] && flag CHECK "CSP has no base-uri"
fi
for h in Cross-Origin-Opener-Policy Cross-Origin-Resource-Policy; do
  v="$(hv $h)"; [ -n "$v" ] && flag OK "$h: $v" || flag INFO "$h not set (recommended by OWASP)"
done
v="$(hv Cross-Origin-Embedder-Policy)"; [ -n "$v" ] && flag OK "Cross-Origin-Embedder-Policy: $v"
XX="$(hv X-XSS-Protection)"
[ -n "$XX" ] && { [ "$(echo "$XX" | tr -d ' ')" = 0 ] && flag OK "X-XSS-Protection: 0" || flag ISSUE "X-XSS-Protection: $XX: the old browser filter can be abused; send 0 or leave it out (OWASP)"; }
[ -n "$(hv Expect-CT)" ] && flag INFO "Expect-CT is retired; remove it"

say ""; say "2c. Cookies set by the home page (values are never shown)"
CK="$(echo "$H" | grep -i '^Set-Cookie:' | cut -d: -f2-)"
if [ -z "$CK" ]; then flag INFO "no cookies set on the home page"
else
  echo "$CK" | while IFS= read -r ck; do
    n="$(echo "$ck" | sed 's/^ *//; s/=.*//' | cut -c1-24)"; miss=""
    [ "$SCHEME" = https ] && ! echo "$ck" | grep -qi '; *secure' && miss="$miss Secure"
    echo "$ck" | grep -qi '; *httponly' || miss="$miss HttpOnly"
    echo "$ck" | grep -qi '; *samesite=' || miss="$miss SameSite"
    if [ -z "$miss" ]; then flag OK "cookie $n: Secure, HttpOnly and SameSite set"
    elif echo "$miss" | grep -q Secure; then flag ISSUE "cookie $n lacks:$miss (OWASP ASVS V3)"
    else flag CHECK "cookie $n lacks:$miss (leave out HttpOnly only if scripts must read it)"; fi
  done
fi

say ""; say "2d. HTTPS redirect and security.txt"
if [ "$SCHEME" = https ]; then
  rr="$(curl -s -o /dev/null -m 15 -A "$UA" -w '%{http_code} %{redirect_url}' "http://$T/")"
  case "$rr" in
    30[18]\ https://*) flag OK "http:// redirects to HTTPS permanently (${rr%% *})";;
    30[27]\ https://*) flag CHECK "http:// redirects to HTTPS with a temporary redirect (${rr%% *}); use 301 or 308";;
    000*) flag INFO "http:// (port 80) does not answer";;
    *) flag ISSUE "http:// does not redirect to HTTPS (answer: ${rr%% *})";;
  esac
fi
r="$(code "$B/.well-known/security.txt")"
if [ "$r" = 200 ] && grep -qi '^Contact:' "$TMP/body"; then
  ex="$(grep -i '^Expires:' "$TMP/body" | head -1 | cut -d: -f2- | sed 's/^ *//' | tr -d '\r')"
  if [ -z "$ex" ]; then flag ISSUE "security.txt has no Expires line (required by RFC 9116)"
  elif [ "$(date -d "$ex" +%s 2>/dev/null || echo 0)" -lt "$(date +%s)" ]; then flag ISSUE "security.txt expired on $ex (RFC 9116)"
  else flag OK "security.txt published with Contact and Expires $ex (RFC 9116)"; fi
else flag CHECK "no /.well-known/security.txt: publish one so people know how to report problems (RFC 9116)"; fi

# ── 3. Version and plugin disclosure ────────────────────────────────────
say ""; say "3. Version / plugin disclosure"
WP=0; grep -q "wp-content/" "$TMP/home" && WP=1
G="$(grep -oiE '<meta[^>]+name="generator"[^>]*>' "$TMP/home" | sed -E 's/.*content="([^"]{0,70}).*/\1/')"
if [ -n "$G" ]; then echo "$G" | while read -r l; do flag ISSUE "generator tag: $l"; done; else flag OK "no generator tags"; fi
if [ $WP = 1 ]; then
  flag INFO "WordPress site; plugins named in page: $(grep -oE 'wp-content/plugins/[a-z0-9_-]+' "$TMP/home" | sed 's#.*/##' | sort -u | tr '\n' ' ')"
  flag INFO "theme: $(grep -oE 'wp-content/themes/[a-z0-9_-]+' "$TMP/home" | sed 's#.*/##' | sort -u | tr '\n' ' ')"
  for p in readme.html license.txt wp-content/debug.log wp-config.php.bak .env .git/HEAD; do
    r="$(code "$B/$p")"; sz=$(wc -c < "$TMP/body")
    case "$p:$r" in
      wp-content/debug.log:200) [ "$sz" -gt 0 ] && flag ISSUE "/$p is public ($sz bytes of PHP errors)" || flag CHECK "/$p is public but empty";;
      .env:200|.git/HEAD:200|wp-config.php.bak:200) grep -qiE '<html|<!doctype' "$TMP/body" || flag ISSUE "/$p is public";;
      readme.html:200|license.txt:200) flag INFO "/$p is public (reveals it is WordPress)";;
    esac
  done
  for pl in $(grep -oE 'wp-content/plugins/[a-z0-9_-]+' "$TMP/home" | sed 's#.*/##' | sort -u); do
    r="$(code "$B/wp-content/plugins/$pl/readme.txt")"
    [ "$r" = 200 ] && v="$(grep -m1 -oiE 'Stable tag: *[0-9.]+' "$TMP/body")" && [ -n "$v" ] && flag ISSUE "plugin $pl readme.txt shows $v"
  done
fi

# ── 4. WordPress accounts and login ─────────────────────────────────────
if [ $WP = 1 ]; then
  say ""; say "4. Author enumeration and login"
  n=0
  for i in $(seq 1 25); do
    loc="$(c -o /dev/null -w '%{redirect_url}' "$B/?author=$i")"
    p="${loc#"$B"}"; p="${p#/}"
    if [ -n "$loc" ] && [ "$p" != "" ] && [ "$p" != "/" ] && [[ "$p" == */* ]]; then
      n=$((n+1)); flag ISSUE "?author=$i -> /$(echo "$p" | sed -E 's#^([^/]+)/([^/]{3})[^/]*/?.*#\1/\2***#')"
    fi
  done
  [ $n = 0 ] && flag OK "?author=1..25 reveals no usernames"
  r="$(code "$B/wp-json/wp/v2/users")"; grep -q '"slug"' "$TMP/body" && flag ISSUE "REST /wp/v2/users lists users" || flag OK "REST /wp/v2/users: $r (no users listed)"
  r="$(code "$B/wp-sitemap-users-1.xml")"; [ "$r" = 200 ] && grep -q '<loc>' "$TMP/body" && flag ISSUE "users sitemap is public" || flag OK "users sitemap: $r"
  r="$(code "$B/wp-json/oembed/1.0/embed?url=$B/")"; grep -q author_name "$TMP/body" && flag ISSUE "oEmbed shows author name" || flag OK "oEmbed author: hidden ($r)"
  r="$(code "$B/wp-login.php")"; grep -q 'name="log"' "$TMP/body" && flag CHECK "wp-login.php shows the login form ($r): confirm lockout and 2FA" || flag OK "wp-login.php: no form shown ($r) - login gate in place"
  r="$(code "$B/xmlrpc.php")"
  m="$(c -H 'Content-Type: text/xml' --data '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params/></methodCall>' "$B/xmlrpc.php")"
  if echo "$m" | grep -q 'system.multicall'; then flag ISSUE "xmlrpc.php answers (system.multicall available: password guessing in bulk)"
  elif echo "$m" | grep -q '<methodResponse'; then flag CHECK "xmlrpc.php answers but without multicall"
  else flag OK "xmlrpc.php blocked ($r)"; fi
  flag CHECK "lockout cannot be tested read-only: try 5 wrong passwords from a phone and confirm the lockout message"
fi

# ── 5. Mail DNS (domains only) ──────────────────────────────────────────
if [ $IS_IP = 0 ]; then
  say ""; say "5. Email authentication DNS"
  D="$T"; D="${D#www.}"
  # Ask two public resolvers: a resolver can keep serving old answers for hours after a DNS change
  q() { { nslookup -type="$1" "$2." 8.8.8.8 2>/dev/null; nslookup -type="$1" "$2." 1.1.1.1 2>/dev/null; } | awk '!seen[$0]++'; }
  spf="$(q TXT "$D" | tr -d '\t"' | grep -io 'v=spf1[^"]*' | head -1)"
  [ -n "$spf" ] && flag OK "SPF: $spf" || flag ISSUE "no SPF record"
  dm="$(q TXT "_dmarc.$D" | tr -d '\t"' | grep -io 'v=DMARC1[^"]*' | head -1)"
  if [ -z "$dm" ]; then flag ISSUE "no DMARC record (_dmarc.$D)"
  else echo "$dm" | grep -qi 'p=none' && flag CHECK "DMARC in monitor mode: $dm" || flag OK "DMARC: $dm"
       echo "$dm" | grep -qi 'rua=' || flag ISSUE "DMARC has no rua= report address, so no reports will arrive"
       pct="$(echo "$dm" | grep -oiE 'pct=[0-9]+' | cut -d= -f2)"; [ -n "$pct" ] && [ "$pct" -lt 100 ] && flag CHECK "DMARC applies to only $pct% of failing mail (pct=$pct)"
       echo "$dm" | grep -qiE 'p=(reject|quarantine)' && echo "$dm" | grep -qi 'sp=none' && flag CHECK "DMARC subdomain policy sp=none: subdomains can still be spoofed"; fi
  mx="$(q MX "$D" | grep -i 'mail exchanger' | sed 's/.*= //; s/\.$//' | tr '\n' ' ')"; flag INFO "MX: ${mx:-none}"
  for s in selector1 selector2 selector1-azurecomm-prod-net selector2-azurecomm-prod-net google default k1 s1 s2; do
    out="$(q CNAME "$s._domainkey.$D")"; cn="$(echo "$out" | grep -i 'canonical name' | sed 's/.*= //' | head -1)"
    cn="${cn%.}"   # Linux nslookup ends names with a dot
    tx="$(q TXT "$s._domainkey.$D" | grep -io 'v=DKIM1' | head -1)"
    if [ -n "$cn" ]; then
      if echo "$cn" | grep -qi "\.$D\$"; then flag ISSUE "DKIM $s CNAME is broken (target ends in .$D - missing trailing dot): $cn"
      elif q TXT "$cn" | grep -qi 'p='; then flag OK "DKIM $s -> $cn"
      else flag CHECK "DKIM $s -> $cn (target has no key yet)"; fi
    elif [ -n "$tx" ]; then flag OK "DKIM $s: TXT key published"; fi
  done
  echo "$mx" | grep -qi 'outlook.com' && ! q CNAME "selector1._domainkey.$D" | grep -qi 'canonical name' && flag ISSUE "Microsoft 365 mail but no DKIM selector1/selector2 CNAMEs"
  if q CNAME "selector1-azurecomm-prod-net._domainkey.$D" | grep -qi 'canonical name' && ! q CNAME "selector2-azurecomm-prod-net._domainkey.$D" | grep -qi 'canonical name'; then
    flag ISSUE "Azure email DKIM selector2-azurecomm-prod-net is missing (both selectors are needed)"
  fi
  for s in selector1 selector2 selector1-azurecomm-prod-net selector2-azurecomm-prod-net google default k1 s1 s2; do
    dbl="$(nslookup -type=CNAME "$s._domainkey.$D.$D." 8.8.8.8 2>/dev/null | grep -i "canonical name")"
    [ -n "$dbl" ] && flag ISSUE "a record was created with the domain twice ($s._domainkey.$D.$D)"
  done
  # Standards: RFC 7208 (SPF), RFC 8659 (CAA), RFC 4033 (DNSSEC), RFC 8461 (MTA-STS), RFC 8460 (TLS-RPT)
  spfc() { tr ' ' '\n' | grep -ciE '^[+~?-]?(include:|a$|a[:/]|mx$|mx[:/]|ptr|exists:|redirect=)'; }
  SPFN=$(q TXT "$D" | tr -d '\t"' | grep -ioc 'v=spf1')
  [ "$SPFN" -gt 1 ] && flag ISSUE "$SPFN SPF records: only one is allowed (RFC 7208)"
  doh() { curl -s -m 15 "https://dns.google/resolve?name=$1&type=$2"; }
  # Only records of the asked type from the Answer part (Authority records also carry "data")
  ans() { local n; case "$2" in A) n=1;; TXT) n=16;; DS) n=43;; CAA) n=257;; *) n=x;; esac
          doh "$1" "$2" | grep -oE "\"type\": *$n,[^{}]*" | grep -oE '"data": *"([^"\\]|\\.)*"' | sed 's/"data": *"//; s/"$//; s/\\"/"/g'; }
  if [ -n "$spf" ]; then
    case " $spf " in
      *" -all "*) flag OK "SPF ends in -all (others may not send as $D)";;
      *" ~all "*) flag INFO "SPF ends in ~all (soft fail); -all is stricter once every sender is listed";;
      *" +all "*|*" ?all "*|*" all "*) flag ISSUE "SPF ends in +all or ?all, so anyone may send as $D";;
      *"redirect="*) :;;
      *) flag ISSUE "SPF has no all at the end";;
    esac
  fi
  if doh "$D" A | grep -q '"Status"'; then
    if [ -n "$spf" ]; then
      n=$(echo "$spf" | spfc)
      for inc in $(echo "$spf" | tr ' ' '\n' | grep -iE '^[+~?-]?include:' | cut -d: -f2-); do n=$(( n + $(ans "$inc" TXT | grep -i 'v=spf1' | spfc) )); done
      [ "$n" -gt 10 ] && flag ISSUE "SPF needs about $n DNS lookups; the limit is 10, so checks may fail (RFC 7208)" || flag OK "SPF needs about $n DNS lookup$([ "$n" = 1 ] || echo s) (limit 10)"
    fi
    caa="$(ans "$D" CAA)"
    [ -n "$caa" ] && flag OK "CAA: $(echo "$caa" | tr '\n' ';' | sed 's/;$//')" || flag CHECK "no CAA records: any certificate authority may issue certificates for $D (RFC 8659)"
    ad="$(doh "$D" A | grep -o '"AD": *[a-z]*' | sed 's/.*: *//')"
    if [ "$ad" = true ]; then flag OK "DNSSEC: answers for $D are signed and validate"
    elif [ -n "$(ans "$D" DS)" ]; then flag ISSUE "DNSSEC is set up (DS record) but answers do not validate"
    else flag CHECK "DNSSEC not enabled: DNS answers for $D can be forged (RFC 4033)"; fi
    if [ -n "$mx" ]; then
      if ans "_mta-sts.$D" TXT | grep -qi 'v=STSv1'; then
        mode="$(curl -s -m 15 "https://mta-sts.$D/.well-known/mta-sts.txt" | tr -d '\r' | grep -i '^mode:' | cut -d: -f2 | tr -d ' ')"
        case "$mode" in
          enforce) flag OK "MTA-STS mode enforce (RFC 8461)";;
          testing) flag CHECK "MTA-STS in testing mode: move to enforce once the TLS reports are clean";;
          *) flag ISSUE "MTA-STS record exists but the policy file is missing or its mode is '${mode:-none}' (RFC 8461)";;
        esac
      else flag CHECK "no MTA-STS: other mail servers may deliver to $D without encryption (RFC 8461)"; fi
      ans "_smtp._tls.$D" TXT | grep -qi 'v=TLSRPTv1' && flag OK "TLS-RPT set up (RFC 8460)" || flag CHECK "no TLS-RPT record: no reports arrive when mail to $D cannot be encrypted (RFC 8460)"
    fi
  else flag CHECK "dns.google (DNS over HTTPS) not reachable: SPF lookups, CAA, DNSSEC, MTA-STS and TLS-RPT not checked"; fi
fi
say ""; say "Legend: ISSUE = fix needed; CHECK = needs a manual test or decision; INFO = for context; OK = fine."
say "Standards named in brackets are listed in README.md."
