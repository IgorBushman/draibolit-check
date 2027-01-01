# Dr. AIbolit website checkup

A GitHub Action that gives your deployed site a 1-minute health checkup after every deploy. It opens the page in a real Chromium browser at desktop (1366 px) and iPhone (375 px) sizes and checks:

- load time and page weight, heavy images
- JavaScript errors and resources that fail to load
- broken links
- mobile layout overflow
- SEO basics and social previews (Open Graph)
- security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options)
- **secret keys leaked into the served JavaScript** — Supabase service_role, Stripe live, OpenAI, Anthropic, AWS, GitHub and more — and public source maps

The result is a 0–100 health score with the issues ranked, written to the job summary.

## Why it matters

Small engineering teams, solo founders, and open-source maintainers often ship web apps and documentation sites without a dedicated QA or security team, so leaked API keys, missing security headers, broken links, or mobile layout bugs can easily reach production unnoticed. `draibolit-check` brings automated post-deploy verification into any GitHub Actions workflow using a real Playwright Chromium browser with no external services or sign-up required. It catches critical issues—including exposed client-side credentials (Supabase, Stripe, OpenAI, Anthropic, AWS, GitHub), public source maps, console errors, and layout overflow—before users encounter them. Over the past months, the project shipped its `v1.0.0` initial release and the `v1.0.1` security hardening update, adding strict SSRF protection across redirects and browser navigation, stricter input validation, safer masked reporting, and automated unit and browser test suites in CI. Because it runs completely self-contained under the MIT License, any repository can adopt it in minutes to keep web deployments safer and healthier by default.

## Usage

Check every successful deployment (Vercel, Netlify and others report deployments to GitHub):

```yaml
name: Site checkup
on:
  deployment_status:
jobs:
  checkup:
    if: github.event.deployment_status.state == 'success'
    runs-on: ubuntu-latest
    steps:
      - uses: IgorBushman/draibolit-check@v1.0.1
        with:
          url: ${{ github.event.deployment_status.environment_url }}
          min-score: 60        # fail below this health score (0 = never)
          fail-on-leaks: true  # fail if secret keys are found
```

Or check a fixed URL on a schedule:

```yaml
on:
  schedule:
    - cron: '0 6 * * 1'
jobs:
  checkup:
    runs-on: ubuntu-latest
    steps:
      - uses: IgorBushman/draibolit-check@v1.0.1
        with:
          url: https://example.com
```

## Inputs

| Input | Default | Description |
|---|---|---|
| `url` | — | Public URL to check (required) |
| `min-score` | `0` | Fail the job if the health score is below this value. A number from 0 to 100, anything else is an error |
| `fail-on-leaks` | `true` | Fail the job if secret keys are found in the served JavaScript. `true` or `false`, anything else is an error |

## Outputs

| Output | Description |
|---|---|
| `score` | Health score 0–100 |
| `critical` | Number of critical findings |

## Limits

Only the given page is checked, without logging in. Key values are masked in the report.

The page under check can send the checker anywhere, so private, local and cloud-metadata addresses are refused everywhere: in the URL itself, after redirects, in links, scripts and source maps, and for everything the browser opens. Chromium's own sandbox is off by default because many runners cannot start it; set the environment variable `CHROMIUM_SANDBOX: '1'` where it works.

## Contributing & Security

- Contributions, bug reports, and feature ideas are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md).
- To report a security issue privately, please see [SECURITY.md](SECURITY.md).

## Need help fixing what it found?

- Free fix guides: https://draibolit.vercel.app/guides
- The same check in a browser, no sign-up: https://draibolit.vercel.app/check?src=en-gh
- Free scan in Telegram: https://t.me/draibolit_bot?start=en-gh_market
- Want a human to fix it? Small fixes $49, others from $80. You get the exact price before any work starts: https://draibolit.vercel.app/request?src=en-gh

MIT License.
