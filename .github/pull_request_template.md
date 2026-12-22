## What and why

<!-- One or two sentences. Link the issue if there is one: Fixes #123 -->

## How it was tested

- [ ] `make check` (fmt, clippy, unit tests)
- [ ] `make deny`
- [ ] On Windows (`make vm-test`, or the `VM tests` workflow) — needed for changes to the DLL, the CLI or the PowerShell suite

## Checklist

- [ ] The PR title follows [Conventional Commits](https://www.conventionalcommits.org/) (`feat: ...`, `fix: ...`) — it becomes the release note
- [ ] Docs updated (`docs/`, README) where behaviour changed; new pages listed in `docs/sidebar.json`
- [ ] No secrets, tokens or tenant-specific values in code, tests or logs
