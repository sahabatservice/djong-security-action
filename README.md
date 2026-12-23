<div align="center">
  <h1>Djong Security &amp; Zero-Dep Audit</h1>
  <a href="https://github.com/marketplace/actions/djong-security-zero-dep-audit"><img src="https://img.shields.io/badge/GitHub%20Marketplace-v0.1.1-24292F?style=flat-square&logo=github" alt="GitHub Marketplace" /></a>
  <a href="https://github.com/sahabatservice/djong-security-action/actions/workflows/ci.yml"><img src="https://github.com/sahabatservice/djong-security-action/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Dependencies-0-16a34a?style=flat-square" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/License-MIT-334155?style=flat-square" alt="MIT License" />
  <br /><br />
  <strong>Zero-dependency GitHub Action for auditing secrets, SSRF metadata literals, dangerous sinks, and external dependency counts.</strong>
  <br />
  <a href="https://sahabatservice.github.io/">Djong Ecosystem Portal</a> &middot;
  <a href="https://github.com/sahabatservice/djong-security-action/releases">Releases</a>
</div>

---

## What It Checks

| Check | Rule / Target | Behavior |
| --- | --- | --- |
| **Hardcoded Secrets** | GitHub tokens (`ghp_`, `github_pat_`), npm tokens, AWS `AKIA`, provider `sk-` keys, PEM private keys | Emits `::error` annotation and fails workflow when `fail-on-secrets: "true"` |
| **SSRF Metadata** | `169.254.169.254` literals | Emits `::warning` annotation |
| **Dangerous Sinks** | `eval(`, `shell_exec(`, `os.system(` | Emits `::warning` annotation |
| **Dependency Count** | `package.json`, `composer.json`, `go.mod`, `Cargo.toml` | Reports total external dependencies; optionally enforces `max-dependencies` |

## Usage

```yaml
name: Security Audit
on: [push, pull_request]

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: sahabatservice/djong-security-action@v0.1.1
        with:
          path: "."
          fail-on-secrets: "true"
          max-dependencies: "0"
```

## Inputs & Outputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Directory to scan |
| `fail-on-secrets` | `true` | Exit non-zero if potential hardcoded secrets are detected |
| `max-dependencies` | `-1` | Maximum allowed external dependencies (`-1` disables check) |

Outputs: `secrets-found`, `warnings-found`, `dependency-count` (also written to `$GITHUB_STEP_SUMMARY`).

## License

MIT
