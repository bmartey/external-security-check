# Security

## Report a problem

Please do not open a public issue for a security problem. Go to the **Security and quality** tab of this repository and choose **Report a vulnerability**. Only the maintainer can see it.

Say what you did, what happened and which version or commit you used. Do not include results for real sites, usernames, addresses, passwords or keys.

This is a small project looked after in spare time, so a reply may take a few days. Fixes go into the newest version only.

## What counts

- The script sending anything other than normal public requests (a login, a password, a form that changes data)
- A full username or other private detail printed without masking
- A crafted web page or DNS answer that makes the script run commands or write files on your computer

A check that misses a problem on your site is not a security problem in the script by itself. Open a normal issue for that.

## How to report

Use private vulnerability reporting: https://github.com/bmartey/external-security-check/security/advisories/new

## What happens next

- You get a reply within 7 days.
- A confirmed vulnerability is fixed in a new release, normally within 30 days, and published as a security advisory that credits you unless you would rather not be named.
- Please keep it private until the fix is released (coordinated disclosure).

## Supported versions

Only the latest release gets security fixes.
