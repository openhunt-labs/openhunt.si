<div align="center">

<a href="https://openhunt.si">
  <img src="apps/web/public/brand/openhunt-icon-rounded.svg" alt="OpenHunt" width="88" height="88">
</a>

<h1>OpenHunt</h1>

<p><strong>Security tools that run in your browser.</strong><br>
Audit code, lockfiles, MCP configs, JWTs, emails and IOCs without uploading a byte.</p>

<p>
  <a href="https://openhunt.si"><img alt="Website" src="https://img.shields.io/badge/openhunt.si-live-ff5a1f?style=flat-square"></a>
  <img alt="Version" src="https://img.shields.io/badge/version-1.1-141413?style=flat-square">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-141413?style=flat-square"></a>
  <img alt="Uploads" src="https://img.shields.io/badge/uploads-0-18794e?style=flat-square">
</p>

<p>
  <a href="https://openhunt.si"><b>Open the app</b></a> ·
  <a href="https://openhunt.si/tools/">Tools</a> ·
  <a href="https://openhunt.si/labs/">Labs</a> ·
  <a href="https://openhunt.si/privacy/">Privacy</a> ·
  <a href="https://openhunt.si/contact/">Contact</a>
</p>

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshot-dark.png">
  <img alt="OpenHunt home screen" src="docs/assets/screenshot-light.png" width="100%">
</picture>

</div>

<br>

OpenHunt is a free, open-source security workbench. Every tool parses and scans your input locally, so source code, secrets, tokens and emails never leave your machine. There is no account, no tracking and no backend, and it keeps working offline after the first visit.

Drop a file or paste anything on the home screen. OpenHunt detects what it is and opens the right tool.

## Highlights

- **Zero retention.** Inputs stay in memory and are gone when you close the tab.
- **No account, no tracking.** No cookies, no analytics scripts, no third-party widgets.
- **Opt-in lookups only.** The few tools that can query public data (OSV, DNS, RDAP, CIRCL) do so only when you click, directly from your browser, and send only the minimum: a package name, a domain or a hash.
- **Works offline.** Once loaded, the whole workbench runs without a network connection.
- **Exportable results.** Copy or download findings as SARIF, Markdown or JSON.

## Tools

### Code and supply chain

| Tool | What it does |
| --- | --- |
| [Code Preflight](https://openhunt.si/tools/code-preflight/) | Static checks for SQLi, command injection, XSS sinks, SSRF, deserialization, path traversal and weak crypto, with line-level fixes. Accepts snippets, diffs or a repo `.zip`. |
| [Secret Scanner](https://openhunt.si/tools/secret-scanner/) | 100+ provider patterns, entropy detection, diff mode and client-bundle leak checks for `NEXT_PUBLIC_` and `VITE_` variables. |
| [Lockfile Scanner](https://openhunt.si/tools/lockfile-scanner/) | Parses npm, pnpm, yarn, pip, poetry, uv, Go, Cargo, Bundler and Composer lockfiles, checks them against OSV and exports CycloneDX or SPDX SBOMs. |
| [CI/CD Auditor](https://openhunt.si/tools/cicd-auditor/) | Finds `pull_request_target` pwn requests, script injection, unpinned actions, over-privileged tokens and risky Dockerfile patterns. |
| [SARIF Viewer + CVSS](https://openhunt.si/tools/sarif-viewer/) | Triage SARIF from Semgrep, CodeQL or Snyk, score with CVSS 3.1 and export advisories for GitHub, HackerOne or Jira. |

### AI and agent security

| Tool | What it does |
| --- | --- |
| [MCP Auditor](https://openhunt.si/tools/mcp-auditor/) | Flags hidden prompt injections, tool shadowing, dangerous scopes and untrusted endpoints in MCP configs, and pins tool definitions with SHA-256. |
| [Rules Backdoor Scanner](https://openhunt.si/tools/agent-rules-scanner/) | Audits `.cursorrules`, `CLAUDE.md`, `AGENTS.md` and `SKILL.md` for hidden directives, registry redirects and covert exfiltration. |
| [Unicode Inspector](https://openhunt.si/tools/unicode-inspector/) | Reveals and strips zero-width characters, Unicode tag smuggling, BiDi overrides (Trojan Source) and homoglyphs. |
| [Log Redactor](https://openhunt.si/tools/log-redactor/) | Replaces keys, IPs, emails, JWTs and hostnames with reversible placeholders before you paste logs into an AI assistant. |

### Everyday security

| Tool | What it does |
| --- | --- |
| [JWT Studio](https://openhunt.si/tools/jwt-studio/) | Decode, verify (HMAC, RSA, ECDSA, EdDSA) and craft tokens. Detects `alg: none`, expiry issues and weak HMAC secrets. |
| [Encoder Chain](https://openhunt.si/tools/encoder/) | Chain Base64, hex, URL, HTML, Unicode, Punycode, gzip, XOR and ROT transforms, with automatic decoding. |
| [Headers & CSP](https://openhunt.si/tools/headers-auditor/) | Grades HTTP security headers and finds CSP bypass gadgets, weak cookie flags and dangerous CORS settings. |

### Blue team and DFIR

| Tool | What it does |
| --- | --- |
| [.eml Analyzer](https://openhunt.si/tools/eml-analyzer/) | SMTP hop timeline, SPF, DKIM and DMARC alignment, Reply-To spoofing, defanged URLs and attachment hashes. |
| [File Triage](https://openhunt.si/tools/file-triage/) | Hashes, magic-byte checks, entropy graph, strings and metadata for any file, without uploading or executing it. |

### OSINT

| Tool | What it does |
| --- | --- |
| [OSINT & IOC Hub](https://openhunt.si/tools/ioc-hub/) | Extract and defang IOCs, grade a domain's email and DNS posture, check RDAP age and pivot to VirusTotal, Shodan, crt.sh and more. |

## Browser labs

Short, hands-on exercises that walk through an attack, trace it and fix it. Each one is a deterministic simulation that never touches a real target, and finishing it gives you a shareable score card.

| Lab | Time |
| --- | --- |
| [MCP Tool Poisoning](https://openhunt.si/labs/mcp-poisoning/) | 4 min |
| [Indirect Prompt Injection & Markdown Exfiltration](https://openhunt.si/labs/prompt-injection/) | 4 min |
| [Spot the Vulnerability: PR Review Challenge](https://openhunt.si/labs/pr-review/) | 5 min |

## Privacy

OpenHunt is built so that it cannot see your data.

- Everything is parsed and scanned on your device.
- The only data stored locally is your favorites, recently used tools, lab progress and UI preferences. Your inputs are never stored.
- The site serves a strict Content Security Policy that only allows the public lookup APIs listed on the [privacy page](https://openhunt.si/privacy/).
- You can erase all local data from the privacy page at any time.

## Security

Found a vulnerability? Please email **admin@openhunt.si** instead of opening a public issue. See [SECURITY.md](docs/SECURITY.md) for scope and details.

## Contributing

Bug reports, false-positive reports and new detection rules are welcome. Open an [issue](https://github.com/openhunt-labs/openhunt.si/issues) or send a pull request.

```bash
pnpm install
pnpm dev     # http://localhost:3000
pnpm test
```

## Support

OpenHunt is free and has no ads. If it saves you time, you can [buy me a coffee](https://buymeacoffee.com/prashantdangi). Sponsorship slots are available on the [sponsor page](https://openhunt.si/sponsor/).

## Contact

- Email: [admin@openhunt.si](mailto:admin@openhunt.si)
- X: [@prashantdangii](https://x.com/prashantdangii)

## License

[MIT](LICENSE) © OpenHunt contributors
