# Security Policy

## Reporting a vulnerability

Please **do not** open a public issue for security problems. Use GitHub's
[private vulnerability reporting](../../security/advisories/new) for this repository instead.

Include what you found, how to reproduce it, and the impact you expect. You will get an answer as soon as possible.

## Scope

In scope:

- Code execution or file writes triggered by a crafted image or a crafted web response
- Leaks of the stored API token, proxy credentials or scan history
- Requests sent to third parties without the user's action, or with more data than documented in the README

Out of scope:

- The behaviour of the third-party websites that are queried
- Antivirus false positives on unsigned builds

## Data handling summary

- History and settings are stored locally in `%LOCALAPPDATA%\XR_OSINT\osint_history.db`.
- The optional Twitter (X) bearer token is encrypted with Windows DPAPI for the current user.
- Photos are only uploaded for visual search after explicit confirmation. The upload is a re-encoded copy without metadata that expires after one hour.
