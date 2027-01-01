# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` | Yes |

## Security Model

`draibolit-check` visits untrusted target URLs inside GitHub Actions runners. To minimize SSRF and data-leak risks:

- Private, loopback, link-local, and cloud-metadata IP ranges are blocked across the initial URL, redirects, checked links, scripts, source maps, and browser requests.
- Detected secret keys are masked in job summaries and logs.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub Issues.

Instead, report them privately via [GitHub Security Advisories](https://github.com/IgorBushman/draibolit-check/security/advisories/new). Include:

- A clear description of the vulnerability and its impact
- Steps to reproduce or a minimal proof of concept
- Any suggested fix, if you have one

We aim to acknowledge reports within 72 hours and coordinate a fix and release as quickly as possible.
