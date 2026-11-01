# Agent instructions

`bunq.sh` is a command-line client for the bunq API. Treat API credentials and account data as sensitive; use test fixtures and placeholders, and never include live account details in examples or logs.

## Working and validation

- Read the README and the affected command before changing CLI behavior or configuration.
- Prefer offline tests and mocks; do not make live financial API calls as validation.
- Before changing GitHub Actions, check whether [pschmitt/ci-workflows](https://github.com/pschmitt/ci-workflows) provides a reusable workflow or action. Preserve current behavior and check coverage, and use `@main` for shared workflow or action references.
