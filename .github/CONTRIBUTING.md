# Contributing

Bug reports, ideas and small fixes are welcome.

## Before you share anything

Never put results for a real site in an issue or a pull request: no domains you check, usernames, addresses or findings. Describe the case with `example.com` instead, or add it to `tests/fake_site.py`.

## Suggest a change

1. For anything larger than a small fix, open an issue first so we can agree on it.
2. Fork the repository and make the change in a new branch.
3. Add or change a case in `tests/fake_site.py` and `tests/test_esc.sh` for what you changed, then run:

   ```
   bash -n esc_check.sh
   bash tests/test_esc.sh
   ```

4. Open a pull request that says what changed, why, and how you tested it.

## Keep it read-only

- Normal public requests only: no logins, no password attempts, no fuzzing, no load, no writes.
- Mask anything that identifies a person (usernames, e-mail addresses).
- Bash, curl, openssl and nslookup only; no new tools to install.
