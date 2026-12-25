# External security check

[![Tests](https://github.com/bmartey/external-security-check/actions/workflows/tests.yml/badge.svg)](https://github.com/bmartey/external-security-check/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/bmartey/external-security-check/badge)](https://scorecard.dev/viewer/?uri=github.com/bmartey/external-security-check)

A quick, **read-only** check of a live website from the outside, the way a scanner or attacker sees it. It's one Bash script, it takes 2 to 5 minutes, and it stores nothing.

```
bash esc_check.sh example.com
```

It checks a site against current published standards: OWASP Secure Headers and ASVS 5.0, CA/Browser Forum certificate rules, Mozilla and NIST TLS guidance, post-quantum key exchange (NIST FIPS 203), and the RFCs for security.txt, SPF, DMARC, DKIM, CAA, DNSSEC, MTA-STS and TLS-RPT. It also finds version and plugin leaks, public files that should be private, and WordPress username leaks. Every finding names the standard it comes from. See [Standards checked](#standards-checked).

**It only sends normal public requests.** No logins, no password attempts, no fuzzing, no load tests, nothing written. **Only check sites you own or manage**, or have written permission to check.

**Contents**
- [Ways to run it](#ways-to-run-it)
- [Option 1: run it yourself](#option-1-run-it-yourself)
- [Option 2: run it in Docker](#option-2-run-it-in-docker)
- [Option 3: let an AI coding agent run it](#option-3-let-an-ai-coding-agent-run-it)
- [What it checks](#what-it-checks)
- [Standards checked](#standards-checked)
- [Privacy: what leaves your computer](#privacy-what-leaves-your-computer)
- [Reading the results](#reading-the-results)
- [Fixing common findings](#fixing-common-findings)
- [Rules](#rules)
- [Troubleshooting](#troubleshooting)
- [Tests](#tests)

## Ways to run it

| Option | Best for | You need |
|---|---|---|
| [1. Run it yourself](#option-1-run-it-yourself) | Linux, Windows with Git Bash, WSL | Bash, curl, OpenSSL 3.5+, nslookup |
| [2. Docker](#option-2-run-it-in-docker) | macOS, or any computer without the right tools | Docker |
| [3. AI coding agent](#option-3-let-an-ai-coding-agent-run-it) | Getting the findings explained and fixes suggested | An agent that can run commands (Claude Code, Codex, Gemini CLI, Cursor, Copilot) plus option 1 or 2 |

All three run the same script with the same read-only rules.

## Option 1: run it yourself

**What you need**

| Tool | Needed for | Notes |
|---|---|---|
| Bash | everything | On Windows, use Git Bash or WSL |
| curl | headers, pages, WordPress checks, DNS over HTTPS | Comes with Git Bash and most Linux systems |
| OpenSSL | certificate and TLS checks | **3.5 or newer** for the post-quantum test (`openssl version`); older versions say CHECK for that line |
| nslookup | e-mail DNS checks | Comes with Windows and most Linux systems (`dnsutils` or `bind-utils` package) |
| GNU `date` and `timeout` | certificate days and TLS handshakes | Built into Linux, WSL and Git Bash. Not on macOS: use Docker instead |

**Steps**

1. Download this repository (Code → Download ZIP) and unzip it, or `git clone` it.
2. Open a terminal in the folder (on Windows: right-click the folder → Open Git Bash here).
3. Run it for a site you manage:

   ```
   bash esc_check.sh example.com
   bash esc_check.sh https://www.example.com/any/page   # the scheme and path are ignored
   bash esc_check.sh 203.0.113.10 http                  # an IP address, or an internal app on plain http
   ```

4. Read the lines marked **ISSUE** first, then **CHECK**.
5. To keep the result: `bash esc_check.sh example.com > example.com-check.txt`. Keep that file private, because it lists your site's weak spots.

The second argument is `https` (default) or `http`. With `http`, the certificate and TLS checks are skipped. With an IP address, the e-mail DNS checks are skipped.

## Option 2: run it in Docker

The image has the right tools built in (Debian with OpenSSL 3.5, GNU coreutils and nslookup) and runs as a normal user, not root.

```
docker build -t external-security-check .
docker run --rm external-security-check example.com
docker run --rm external-security-check 203.0.113.10 http
```

- To check an app running on your own computer, use `host.docker.internal:<port>` on Windows and macOS (`docker run --rm external-security-check host.docker.internal:8080 http`), or add `--network host` on Linux and use `127.0.0.1:<port>`.
- To keep the result: `docker run --rm external-security-check example.com > example.com-check.txt`.
- Nothing is stored in the container; `--rm` removes it after the run.

## Option 3: let an AI coding agent run it

This works with an agent that can run commands on your computer, such as Claude Code, Codex, Gemini CLI, Cursor or GitHub Copilot in agent mode. The agent reads [AGENTS.md](AGENTS.md) (Claude Code reads it through `CLAUDE.md`) for its rules: read-only, only sites you named, no logins, usernames kept masked.

Start a chat in this folder, change the domain, and paste this:

```
Run the external security check on my site: example.com. I manage this site.

1. Read AGENTS.md and README.md first.
2. Run it with Bash if Bash, curl, OpenSSL 3.5+ and nslookup are available (bash esc_check.sh example.com).
   Otherwise, if Docker is available, build and run the Docker image as the README shows. If neither works, tell me what to install.
3. Give me a table of the confirmed findings (ISSUE lines), most serious first: what it is, why it matters, and the fix.
4. Then list the CHECK lines and what I need to test or decide for each.
5. For each fix, say where it is made: the site's admin panel, the web server or proxy, the hosting panel, or DNS.
6. Do not try to log in, guess passwords, test lockout or send anything other than the script's own requests. Do not save the results anywhere unless I ask.
```

**More prompts**

```
I fixed some findings. Run the check on example.com again and tell me what is fixed, what is still open and anything new.
```

```
Run the check on example.com and save the results privately to example.com-check.txt. Then write the fixes as numbered steps I can follow in my site's admin panel.
```

```
Explain this check's output line in plain words and how to fix it: <paste one line>
```

Read what your agent wants to run before you approve it.

## What it checks

The sections in the output, in order. Each finding gets a mark: ISSUE, CHECK, INFO or OK.

**1. TLS certificate**
- The issuer and how many days are left. 30 days or fewer is an ISSUE.

**1b. TLS versions and quantum readiness**
- TLS 1.3 is supported; TLS 1.0 and 1.1 are refused. This is judged by the cipher actually agreed, not by the version requested.
- Hybrid post-quantum key exchange `X25519MLKEM768` is supported. If it isn't, the check says which group the server picks instead. It also notes `SecP384r1MLKEM1024` (CNSA 2.0 level).
- Certificate key type and size: RSA below 2048 bits is an ISSUE. Otherwise INFO, because no public certificate authority issues post-quantum certificates yet.

**1c. Certificate trust, lifetime and TLS 1.2 ciphers**
- The certificate chain is complete and trusted, and the name matches the site.
- Certificate lifetime:
  - Over 398 days: ISSUE, because browsers refuse it.
  - Over 200 days: INFO. Under CA/Browser Forum ballot SC-081, new public certificates may last 200 days from 15 March 2026, 100 days from 2027 and 47 days from 2029, so renewal should be automatic.
- TLS 1.2 ciphers:
  - RSA key exchange accepted: ISSUE, because there's no forward secrecy.
  - 3DES or RC4 accepted: ISSUE.
  - No AES-GCM or ChaCha20 with forward secrecy: ISSUE.
  - CBC ciphers still accepted: CHECK.

**2. Security headers** (home page)
- `Strict-Transport-Security`, `Content-Security-Policy` (enforced or report-only), `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`.
- Version disclosure in `Server`, `X-Powered-By`, `X-AspNet-Version` and `X-Generator`. A version number there is an ISSUE.

**2b. Header quality**
- HSTS: `max-age` of at least one year, `includeSubDomains`, and whether `preload` is asked for.
- CSP:
  - `'unsafe-inline'` scripts without nonces or hashes; `'unsafe-eval'`; scripts allowed from any site (`*`, `https:`, `data:`).
  - No `script-src` or `default-src` at all.
  - Missing `frame-ancestors`, `object-src 'none'` or `base-uri`.
- `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy` (INFO when missing). `Cross-Origin-Embedder-Policy` is shown when set.
- `X-XSS-Protection` other than `0` is an ISSUE, because the old browser filter can be abused. A retired `Expect-CT` header is noted.

**2c. Cookies** (set by the home page)
- Each cookie has `Secure` (on HTTPS), `HttpOnly` and `SameSite`. Only cookie names are shown, never values.

**2d. HTTPS redirect and security.txt**
- `http://` redirects permanently (301 or 308) to HTTPS.
- `/.well-known/security.txt` exists, has a `Contact` line, and an `Expires` date that hasn't passed.

**3. Version and plugin disclosure**
- Generator meta tags.
- WordPress plugins and theme named in the page.
- Public `readme.html`, `license.txt`, `wp-content/debug.log`, `.env`, `.git/HEAD` and `wp-config.php.bak`.
- Plugin `readme.txt` version tags.

**4. WordPress accounts and login** (WordPress sites only)
- Username leaks through `?author=1` to `25` (usernames are masked in the output), the REST users list, the users sitemap and oEmbed author data.
- Whether `wp-login.php` shows a login form, or a login gate is in place.
- XML-RPC, and whether `system.multicall` is available, which allows password guessing in bulk.
- A reminder to test lockout yourself (see [Rules](#rules)).

**5. E-mail and domain DNS** (domains only)
- SPF:
  - exactly one record
  - ending in `-all` (`~all` is INFO; `+all`, `?all` or no `all` is an ISSUE)
  - 10 DNS lookups or fewer, counted one include level deep, so treat it as an estimate
- DMARC:
  - missing is an ISSUE; monitor mode `p=none` is a CHECK
  - no `rua=` report address
  - `pct` under 100
  - `sp=none` under a stronger policy
- MX.
- DKIM for Microsoft 365 (`selector1`/`selector2`), Azure Communication Services (`selector1/2-azurecomm-prod-net`), Google, SendGrid (`s1`/`s2`), `k1` and `default`:
  - broken CNAMEs (missing trailing dot, so the target ends in your own domain)
  - records created with the domain twice
- CAA: which certificate authorities may issue certificates for the domain.
- DNSSEC: whether answers for the domain are signed and validate.
- MTA-STS (when the domain has MX): a published policy, and whether it's in `enforce` mode.
- TLS-RPT (when the domain has MX): a reporting address for mail encryption failures.

## Standards checked

| Standard | What it covers here | Sections |
|---|---|---|
| [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/) | Which headers to send and their recommended values, `X-XSS-Protection: 0`, cross-origin headers | 2, 2b |
| [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/) | HTTPS everywhere, HSTS, CSP, cookie flags | 1c, 2, 2b, 2c |
| [W3C Content Security Policy Level 3](https://www.w3.org/TR/CSP3/) | Nonces and hashes instead of `unsafe-inline`, `frame-ancestors`, `object-src`, `base-uri` | 2b |
| [RFC 6797: HSTS](https://www.rfc-editor.org/rfc/rfc6797) and [hstspreload.org](https://hstspreload.org/) | HSTS `max-age`, `includeSubDomains`, `preload` | 2, 2b |
| [RFC 8446: TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446) and [RFC 8996: TLS 1.0 and 1.1 retired](https://www.rfc-editor.org/rfc/rfc8996) | TLS versions | 1b |
| [Mozilla Server Side TLS](https://wiki.mozilla.org/Security/Server_Side_TLS) and [NIST SP 800-52 Rev. 2](https://csrc.nist.gov/pubs/sp/800/52/r2/final) | Forward secrecy, AEAD ciphers, no CBC, 3DES or RC4 | 1c |
| [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) and the IETF hybrid key exchange drafts | Post-quantum key exchange `X25519MLKEM768` | 1b |
| [CA/Browser Forum Baseline Requirements](https://cabforum.org/working-groups/server/baseline-requirements/) (ballot SC-081) | Certificate lifetime: 398, 200, 100 and 47 days | 1c |
| [RFC 9116: security.txt](https://www.rfc-editor.org/rfc/rfc9116) | How people report security problems to you | 2d |
| [RFC 7208: SPF](https://www.rfc-editor.org/rfc/rfc7208) | One record, `-all`, the 10-lookup limit | 5 |
| [RFC 7489: DMARC](https://www.rfc-editor.org/rfc/rfc7489) | Policy, `pct`, `sp`, `rua` reports | 5 |
| [RFC 6376: DKIM](https://www.rfc-editor.org/rfc/rfc6376) | Signing keys published, broken CNAMEs | 5 |
| [RFC 8659: CAA](https://www.rfc-editor.org/rfc/rfc8659) | Which certificate authorities may issue | 5 |
| [RFC 4033: DNSSEC](https://www.rfc-editor.org/rfc/rfc4033) | Signed, validating DNS answers | 5 |
| [RFC 8461: MTA-STS](https://www.rfc-editor.org/rfc/rfc8461) and [RFC 8460: TLS-RPT](https://www.rfc-editor.org/rfc/rfc8460) | Encrypted mail delivery, and reports when it fails | 5 |

The script names the standard in brackets after a finding, for example `(RFC 8461)`. Standards change: if one of these is updated, open an issue.

## Privacy: what leaves your computer

- **The site you check** gets ordinary requests: the home page, a few public addresses, TLS handshakes, and one XML-RPC listing request on WordPress sites. Nothing is posted that changes data.
- **Public DNS services** get the domain name only: Google (8.8.8.8 and dns.google) and Cloudflare (1.1.1.1). DNS over HTTPS (dns.google) is used for CAA, DNSSEC, MTA-STS, TLS-RPT and SPF lookups, because some networks block direct DNS to outside servers.
- **Nothing is stored** by the script. The output goes to your terminal only, unless you save it.

## Reading the results

| Mark | Meaning | What to do |
|---|---|---|
| **ISSUE** | Confirmed problem | Fix it |
| **CHECK** | Can't be decided read-only | Test it yourself or decide (for example lockout, DMARC policy) |
| **INFO** | Context | Nothing, unless it surprises you |
| **OK** | Fine | Nothing |

Example output (shortened):

```
2. Security headers (home page)
  [OK] Strict-Transport-Security: max-age=31536000
  [ISSUE] X-Powered-By discloses: PHP/7.4.3
2b. Header quality
  [ISSUE] CSP allows 'unsafe-inline' scripts: use nonces or hashes (OWASP, CSP Level 3)
  [CHECK] CSP has no frame-ancestors (X-Frame-Options covers older browsers only)
2c. Cookies set by the home page (values are never shown)
  [CHECK] cookie sid lacks: HttpOnly SameSite (leave out HttpOnly only if scripts must read it)
2d. HTTPS redirect and security.txt
  [CHECK] no /.well-known/security.txt: publish one so people know how to report problems (RFC 9116)
4. Author enumeration and login
  [ISSUE] ?author=1 -> /author/adm***
  [CHECK] lockout cannot be tested read-only: try 5 wrong passwords from a phone and confirm the lockout message
5. Email authentication DNS
  [CHECK] no MTA-STS: other mail servers may deliver to example.com without encryption (RFC 8461)
```

**Lockout is never tested by the script.** Deliberate failed logins could lock your own office or network out. Test it from a phone on mobile data instead.

## Fixing common findings

**In the site's admin panel** (WordPress, with a code-snippets plugin, no server access needed):
- **Author enumeration:** run the `template_redirect` check at **priority 1**, *and* return `false` from `redirect_canonical` for `?author=` requests. At the default priority, WordPress's own redirect reveals the username first.
- **REST users list and users sitemap:** remove the `/wp/v2/users` endpoints for visitors who aren't signed in, and turn off the users sitemap (`wp_sitemaps_add_provider`).
- **Security headers from PHP:** add only the headers the web server doesn't already send, to avoid duplicates. Start CSP as `Content-Security-Policy-Report-Only` and enforce it once the browser console is clean. If a page cache plugin is used, make sure it caches the headers too, then clear the cache.
- **Generator tags:** remove WordPress's with `remove_action('wp_head', 'wp_generator')`. A plugin that adds its own tag from a class instance can't be removed by class name: find its callback in `$wp_filter['wp_head']` and remove that.
- **Plugin APIs that answer visitors:** if a plugin has no setting to switch an endpoint off, block the query parameter or the not-signed-in AJAX action it uses.
- **XML-RPC:** block `xmlrpc.php` unless an app (such as a mobile app) needs it.
- **Login form:** put a login gate or a hidden login address in front of `wp-login.php`, and turn on lockout and two-factor sign-in.

- **Cookies:** add `Secure`, `HttpOnly` and `SameSite=Lax` (or `Strict`) in the code or plugin that sets them.
- **security.txt:** publish `/.well-known/security.txt` with `Contact:` and `Expires:` (a date within a year), as [securitytxt.org](https://securitytxt.org/) shows. Renew it before it expires.

**At the web server or proxy:**
- **TLS 1.0 and 1.1:** switch them off.
- **TLS 1.2 ciphers:** use the [Mozilla SSL Configuration Generator](https://ssl-config.mozilla.org/) "intermediate" profile: ECDHE with AES-GCM or ChaCha20 only (no RSA key exchange, CBC, 3DES or RC4).
- **HSTS:** `max-age=31536000; includeSubDomains` once every subdomain has HTTPS; add `preload` only when you're sure.
- **HTTP to HTTPS:** a permanent redirect (301 or 308) for every `http://` address.
- **Cross-origin headers:** `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Resource-Policy: same-origin` (or `same-site`), after testing pop-ups and embedded content.
- **X-XSS-Protection:** send `0`, or remove it. Remove `Expect-CT`.
- **Certificates:** renew automatically (ACME, for example Let's Encrypt or your certificate authority's ACME service), because lifetimes are shrinking to 47 days by 2029.
- **Post-quantum key exchange:** enable `X25519MLKEM768` (for example nginx built with OpenSSL 3.5+, or Traefik on Go 1.24+).
- **Version headers:** hide `Server` and `X-Powered-By` versions.
- **Public files:** deny `.env`, `.git/`, backups and logs.

**At the DNS host:**
- **Broken DKIM CNAME:** add the trailing dot to the target, or use the DNS host's own form.
- **DMARC `p=none` or no `rua=`:** add a `rua=` address, read the reports for a few weeks, then move to `quarantine` and `reject`.
- **SPF:** keep one record, end it in `-all` once every sender is listed, and stay under 10 lookups (replace includes you no longer use).
- **CAA:** add `issue` records only for the certificate authorities you use, plus an `iodef` address for reports.
- **DNSSEC:** turn on signing at the DNS host, then add the DS record at the domain registrar.
- **MTA-STS:** publish `_mta-sts` TXT and a policy file at `https://mta-sts.<domain>/.well-known/mta-sts.txt`; start in `testing` mode and move to `enforce`.
- **TLS-RPT:** add a `_smtp._tls` TXT record with a `rua=mailto:` address to receive failure reports.

After fixing, run the check again and compare.

## Rules

- Read-only, normal public requests only.
- Only sites you own or manage, or have written permission to check.
- Never test lockout with the script.
- Usernames are masked. Keep saved results private: they map your site's weak spots.
- For a full code-level review of an app you're building, use a code audit instead. This check is the outside view of a running site.

## Troubleshooting

| Problem | What to do |
|---|---|
| `no certificate read on port 443` | The site doesn't answer on 443, or a firewall blocks you. Try `http` |
| `local OpenSSL ... cannot test post-quantum key exchange` | Install OpenSSL 3.5 or newer (`openssl version`) |
| `date: invalid option -- 'd'` (macOS) | Use the Docker option |
| E-mail DNS lines missing or timing out | Your network may block outside DNS servers. Run it from another network |
| `dns.google (DNS over HTTPS) not reachable` | Your network blocks dns.google. CAA, DNSSEC, MTA-STS, TLS-RPT and the SPF lookup count are skipped; the other checks still run |
| A cookie or header line looks doubled | The site sent that header twice; that is worth fixing too |
| WordPress checks don't run | The home page doesn't mention `wp-content/`, so the script treats it as not WordPress |

## Tests

```
bash -n esc_check.sh
bash tests/test_esc.sh
```

`tests/test_esc.sh` starts a local fake WordPress site (`tests/fake_site.py`, Python 3 needed) with planted problems, runs the check against it, and makes sure each problem is found and the username is masked. GitHub runs it on Linux and Windows, and also builds the Docker image and runs it against the fake site.

## Related tools

- **Use it with an AI agent:** [Agent Skills](https://github.com/bmartey/agent-skills) has an `external-security-check` skill for this tool. In Claude Code: `/plugin marketplace add bmartey/agent-skills`, then `/plugin install agent-skills@agent-skills`.

More small open tools by the same author:

- [AI Memory Starter Kit](https://github.com/bmartey/ai-memory-starter-kit): a memory for your AI coding assistant that lasts between chats
- [Local Release Pipeline](https://github.com/bmartey/local-release-pipeline): CI, staging and release for small web apps, from your own computer
- [Clean GitHub Copy](https://github.com/bmartey/clean-github-copy): publish a clean, general copy of a private project
- [Secure App Starter](https://github.com/bmartey/secure-app-starter): security standards, an app checklist and passkey sign-in
- [Agent Skills](https://github.com/bmartey/agent-skills): skills that let an AI coding agent run these tools for you
- [SSL Converter](https://github.com/bmartey/ssl-converter): convert certificates and keys between formats
- [Domain Search](https://github.com/bmartey/domain-search): find your hostnames and watch their certificates and uptime

## Contributing and security

See [CONTRIBUTING](.github/CONTRIBUTING.md) and [SECURITY](.github/SECURITY.md).

## Licence

MIT. See [LICENSE](LICENSE).
