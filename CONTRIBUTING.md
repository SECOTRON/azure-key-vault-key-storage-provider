# Contributing

Thanks for helping! Bug reports, docs fixes and pull requests are all welcome.

## Ground rules

- Open an [issue](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/issues/new/choose)
  or a [discussion](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/discussions)
  before large changes.
- Security issues: **never** in public, see [SECURITY.md](SECURITY.md).
- By contributing you agree your contribution is licensed under this repository's
  [license](LICENSE) (FSL-1.1-ALv2), and you confirm you have the right to submit it.
- Be kind: [Code of Conduct](CODE_OF_CONDUCT.md).

## Build and test

Rust (stable), on macOS / Linux / Windows:

```bash
make check        # fmt + clippy + unit tests (fake Key Vault + local mock HTTP server)
make deny         # licence / advisory policy (cargo-deny)
make build-windows  # Windows DLL + CLI via mingw (needs x86_64-pc-windows-gnu + mingw-w64)
```

On Windows, `cargo build --release` produces `secotron_akv_ksp.dll` and `secotron-akv-ksp.exe`.
PowerShell helpers are tested with Pester: `Invoke-Pester tests/powershell`.

### Integration tests on real Windows VMs (optional, billable)

Needs `tofu`, `az login` on a subscription you own, and the mingw target.

```bash
make vm-up        # vaults (Standard + Premium) with RSA/EC/HSM keys, storage, Windows VM
make vm-test      # build, upload, run the AD CS suite on the VM (CA_KEY=StdRsa|PremRsa|StdEc)
make docs-test    # run the README quick start + TROUBLESHOOTING commands exactly as written
scripts/azure/sp-test.sh   # service principal auth (throwaway app registration, deleted after)
make vm-down      # destroy everything
```

Maintainers can run the same suite in CI by adding the **`run-vm-tests`** label to a pull request
(never runs for forks).

## Pull requests

- Branch from `main`; keep PRs focused.
- **Conventional Commits** in the PR title (checked): `feat(ksp): …`, `fix(keyvault): …`,
  `docs: …`, `ci: …`. The title becomes the commit message and drives the changelog and version.
- CI must be green (the *CI gate* check). Copilot and a maintainer review every PR.
- Add or update tests for behaviour changes. Changed a command in README or TROUBLESHOOTING?
  It is executed by `make docs-test` (and in the VM tests), so keep it runnable.
- Update docs and diagrams (`docs/diagrams/*.drawio`,
  export PNG with draw.io: `draw.io -x -f png -s 2 -b 20 -o x.png x.drawio`).

## Releases

[release-please](https://github.com/googleapis/release-please) keeps a release PR open from the
commits on `main`. Merging it creates a draft release; the Release workflow builds the MSI, zip,
SBOM, checksums, winget manifests and provenance attestations, then publishes. Releases are
immutable.
