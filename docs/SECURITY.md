# Security Policy

## Reporting a vulnerability

Please email **admin@openhunt.si** with steps to reproduce. Don't open a public issue for vulnerabilities. We aim to acknowledge reports within 72 hours.

In scope:

- Any way for user input to leave the browser without an explicit user action.
- XSS or script execution through crafted inputs (files, `.eml`, SARIF, JWTs, lockfiles, etc.).
- CSP bypasses on the deployed site.
- Persistence of user inputs in storage. Only favorites, recents, lab progress and the theme should be stored.

Out of scope: detection false positives and negatives (open a regular issue), and findings on third-party APIs we link to.

## Guardrails we keep

OpenHunt deliberately does **not** ship:

- server-side scanners, upload sandboxes, or shared API-key proxies;
- people-search or doxxing tooling;
- auto-exploitation frameworks;
- ad networks, analytics trackers, or embedded social widgets;
- login walls.

The browser labs are deterministic simulations. They never contact real targets.
