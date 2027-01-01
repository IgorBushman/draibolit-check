# Contributing to draibolit-check

Thank you for your interest in contributing to **draibolit-check**! Bug reports, security improvements, test cases, documentation updates, and pull requests are all welcome.

## Development Setup

Requirements:

- Node.js `>= 20` (CI runs on Node.js 22)
- npm

Clone the repository and install dependencies:

```bash
git clone https://github.com/IgorBushman/draibolit-check.git
cd draibolit-check
npm ci
```

## Running Tests

Fast unit & security tests (no browser required):

```bash
npm test
```

Full browser integration tests (installs Chromium via Playwright):

```bash
npx playwright install --with-deps chromium
npm run test:browser
```

## Pull Request Guidelines

1. Fork the repository and create a feature or fix branch from `main`.
2. Keep changes focused and small, with clear commit messages.
3. Add or update tests in `test/` for any behavioral or security changes.
4. Make sure `npm test` (and `npm run test:browser` for browser-related changes) passes locally before opening a PR.
5. Never commit real secret keys—use synthetic test fixtures when testing leak detection rules.

## Reporting Bugs & Requesting Features

Please use the repository's [GitHub Issues](https://github.com/IgorBushman/draibolit-check/issues) and select the Bug Report or Feature Request template.

For security vulnerabilities, please follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## Code of Conduct

All contributors are expected to follow our [Code of Conduct](CODE_OF_CONDUCT.md).
