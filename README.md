# Djong Security & Zero-Dep Audit (GitHub Action)

Zero-dependency GitHub Action that audits repositories for hardcoded secrets, cloud metadata SSRF literals, dangerous execution sinks, and external dependency counts across JavaScript, Python, PHP, .NET, Go, and Rust projects.

## Usage

```yaml
name: Security Audit
on: [push, pull_request]

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: sahabatservice/djong-security-action@v0.1.0
        with:
          fail-on-secrets: "true"
          max-dependencies: "0"
```

## License

MIT
