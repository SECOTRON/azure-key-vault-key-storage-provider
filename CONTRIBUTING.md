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
make vm-test      # build, upload, run the AD CS suite on the VM (CA_KEY=StdRsa|PremRsa|StdEc|PremEc|StdRsa3072|StdEcP384; SUB_CA=1 adds the subordinate CA stages)
make docs-test    # run the quick start + troubleshooting commands (docs/) exactly as written
make migration-test  # run docs/setups/adcs-migrate-existing-ca.md: an existing software-key CA converted in place, with rollback
scripts/azure/sp-test.sh   # service principal auth (throwaway app registration, deleted after)
make vm-down      # destroy everything
```

#### VM tests in CI

The *VM tests* workflow runs the same suites on Azure. It has two jobs: a **build** job on a
Windows runner (no Azure access) compiles with `--locked` and builds the MSI, and the **vm**
job downloads that artifact, never compiles, and installs the provider on each VM through the
MSI (including an upgrade and an uninstall check). Azure access is OIDC only and tied to a
GitHub environment:

| Trigger | Environment | Gate |
| --- | --- | --- |
| weekly schedule, manual run on `main` | `azure-vm-tests` | deployments from `main` only |
| `run-vm-tests` label on a pull request, manual run on any other branch | `azure-vm-tests-pr` | a maintainer approves the run (*Review deployments*) |

Adding the **`run-vm-tests`** label starts a run (never for forks); new pushes do not re-run
it, remove and re-add the label. Each matrix job waits for the approval, so with more images
than `max-parallel` the later jobs may ask again. Read the diff before approving: the
approved job runs the pull request's scripts with access to the CI resource group.
OpenTofu state of CI runs is encrypted (`TF_STATE_PASSPHRASE`, an environment secret).
Nobody else can spend the Azure budget: the federated credentials of the CI app accept only
these two environments (immutable OIDC subjects), `azure-vm-tests` deploys from `main` only,
`azure-vm-tests-pr` needs a maintainer's approval, pull requests from forks never get an Azure
token (and need approval before any workflow runs), and only maintainers can add labels or start
runs by hand. The `azure-vm-quota` concurrency group and the subscription's vCPU quota cap how
much runs at once; *VM cleanup* removes anything a run leaves behind.
Azure setup: [`scripts/azure/bootstrap-ci.sh`](scripts/azure/bootstrap-ci.sh), then
`make shared-apply`; GitHub settings: [`scripts/repo/apply-settings.sh`](scripts/repo/apply-settings.sh).

**Cost model.** Each CI run creates its own VM, Standard vault (software keys, no key fee),
storage and monitoring, and destroys them at the end; the VM is billed per minute. Key Vault
HSM keys are different: they are billed per key version and month, even if deleted an hour
later (RSA-HSM 2048 ≈ 1 USD, RSA-HSM 3072/4096 and EC-HSM ≈ 5 USD). CI therefore never creates
HSM keys: all runs share one persistent Premium vault with fixed HSM keys (≈ 11 USD/month),
managed separately in [`infra/shared`](infra/shared) (`make shared-plan` / `make shared-apply`,
own state, never destroyed by a run). A run only grants its VM identity *Key Vault Crypto User*
on those keys, and removes that again. Local `make vm-up` still creates its own Premium vault
unless you set `existing_premium_vault`.

#### Enterprise CA and soak tests (quarterly)

Two more workflows use the same build / OIDC / environment split and only software keys in
the run's Standard vault (no HSM key fees). They alternate months, so at most one runs a month:

| Workflow | When | What | Cost per run |
| --- | --- | --- | --- |
| *VM tests (Enterprise CA)* | 2 Jan / Apr / Jul / Oct, on demand | A domain controller VM and a CA VM (Windows Server 2022, one VNet). The DC creates a throwaway forest; the CA VM joins it, installs an **Enterprise root CA** on a Key Vault key, enrolls a certificate from the *Machine* template, and runs an **Online Responder** whose OCSP signing key is a second Key Vault key (`certreq` with `UseExistingKeySet`). OCSP *good* and, after revocation, *revoked* answers are checked against Key Vault's public key. Then a DNSSEC phase on the DC (the provider creates the KSK in a dedicated per-run vault; CNG create/delete and RSA decryption round trips) and an AD FS phase (token signing on a third key). About 50 minutes. | 2 VMs × ~1 h ≈ 0.6 USD |
| *VM soak test* | starts 2 Feb / May / Aug / Nov, on demand (`mode=start`, `hours`) | One VM with a standalone root CA on `StdRsa`: a single long-lived process signs through .NET every 5 minutes, the CA publishes a CRL every 10 minutes, the CA service restarts once after an hour, for 26 hours. Crosses the ~24 h managed identity token lifetime and the provider's 5-minute public key cache many times; any failure or provider error event fails it. The start job exits after setup; a *collect* run every 6 hours evaluates and destroys finished soaks. | ~27 VM hours ≈ 7 USD |

Soak environments carry the tag `ttl_hours` (and the same metadata on their state blob), which
the cleanup workflow honours instead of its default 4 hours; their daily auto-shutdown is off.
Locally, with your own environment (`tofu apply -var run_id=<name>` creates `rg-akvksp-<name>`):

```bash
tofu -chdir=infra apply -var run_id=ent1 -var enable_domain_controller=true
scripts/ci/enterprise-test.sh                 # PREBUILT_PKG=<dir with CI-built MSI> to install via MSI
SOAK_HOURS=1 scripts/ci/soak.sh start && sleep 3700 && scripts/ci/soak.sh collect
```

## Pull requests

- Branch from `main`; keep PRs focused.
- **Conventional Commits** in the PR title (checked): `feat(ksp): …`, `fix(keyvault): …`,
  `docs: …`, `ci: …`. The title becomes the commit message and drives the changelog and version.
- CI must be green (the *CI gate* check). Copilot and a maintainer review every PR.
- Add or update tests for behaviour changes. Changed a command in
  `docs/get-started/quickstart.md`, `docs/operations/troubleshooting.md` or a `<!-- test: … -->`
  block of `docs/setups/adcs-migrate-existing-ca.md`? It is executed by `make docs-test` /
  `make migration-test` (and in the VM tests), so keep it runnable.
- Update docs and diagrams. A diagram is `docs/diagrams/<name>.drawio` with two pages: draw only
  the `dark` page, in the site palette (see `scripts/diagrams.py`), then `make diagrams` (draw.io
  desktop CLI) rewrites the `light` page and exports `<name>.dark.svg` + `<name>.light.svg` with
  Inter embedded. CI runs `make diagrams-check`. Pages show both, each in its own colour scheme:
  `![alt](../diagrams/x.light.svg#gh-light-mode-only)` and
  `![alt](../diagrams/x.dark.svg#gh-dark-mode-only)`.

## Documentation site

`docs/` is the source of the KSP section of [docs.secotron.eu/ksp](https://docs.secotron.eu/ksp/),
built with [Starlight](https://starlight.astro.build) by the
[SECOTRON/docs](https://github.com/SECOTRON/docs) portal from this repository's `main`.

- One Markdown page per topic, with `title` and `description` frontmatter and no `# ` heading
  (the title is the heading). Sections: `get-started/`, `setups/` (one page per setup, outline:
  prerequisites, Key Vault and roles, configuration, steps, verify, rollback), `concepts/`,
  `operations/`, `security/`, `reference/`.
- Link pages with relative `.md` paths (`../setups/adcs-new-ca.md#steps`): they work on GitHub,
  and the build turns them into site URLs. Images stay next to the pages (`docs/diagrams/`).
- Every page is listed in `docs/sidebar.json`. UPPERCASE `.md` files under `docs/` are stubs for
  old links, not pages.
- `make docs-site` builds the section locally (Node 24) exactly as the *Docs site* CI job does:
  frontmatter, sidebar and every internal link and anchor are checked.

## Releases

[release-please](https://github.com/googleapis/release-please) keeps a release PR open from the
commits on `main`. Only product changes (`feat`, `fix`, `perf`, `refactor`, `revert`, `chore`)
open one; `docs`, `ci`, `test` and `build` commits, and changes under `infra/`, `.github/`,
`scripts/ci/`, `scripts/repo/` and `docs/diagrams/`, never cut a release. Merging it creates a draft release; the Release workflow builds the MSI, zip,
SBOM, checksums, winget manifests and provenance attestations, then publishes. Releases are
immutable. Nobody may move or delete `v*` tags (ruleset *release tags*), and the release
build stops unless the tag points at the commit release-please released. The build job is
read-only; a separate job attests and publishes. Verify a download with
`gh attestation verify <file> --repo SECOTRON/azure-key-vault-key-storage-provider --signer-workflow SECOTRON/azure-key-vault-key-storage-provider/.github/workflows/release.yml`.

The binaries and the MSI are Authenticode-signed through SECOTRON's Azure Artifact Signing
(reusable workflow in [SECOTRON/.github](https://github.com/SECOTRON/.github), environment
`release-signing`). After publishing, the *winget* job validates and test-installs the winget
manifests on a clean Windows runner (winget client pinned by SHA-256) and opens the
`microsoft/winget-pkgs` pull request. It needs the `winget` environment: secret `WINGET_TOKEN`
(classic token of the fork owner, `public_repo` only) and optionally the variable
`WINGET_FORK_OWNER`. Run *winget validate* by hand to check or resubmit a version.

### Azure quota

The test subscription allows 20 vCPUs in the region (Total Regional and the Dsv7 family). The VM
matrix (3 VMs at a time) and the
enterprise test share one concurrency group (`azure-vm-quota`) so they queue rather than fail
at Provision; a running soak test (1 VM) fits next to either. If you raise `max-parallel` or add
images in parallel, request a higher Total Regional vCPU quota first.

The matrix and the enterprise test ask for **Spot** VMs (`SPOT=true`, about 80 % cheaper) and
fall back to regular VMs when Azure refuses them. Spot VMs count against a separate quota,
**Total Regional Spot vCPUs** (3 by default here: one test VM). Request 12 or more in the
region (Azure portal → Quotas → Compute) so a whole matrix batch runs on Spot. The soak test
never uses Spot: an eviction would end it. An evicted VM fails its run; run it again.

## Workflow credentials

Release and docs workflows use short-lived tokens of two GitHub Apps owned by SECOTRON. The apps trust the workflow itself
(workload federation, a GitHub public preview), so no private key is stored. Without an app they fall back
to the tokens `RELEASE_TOKEN` and `DOCS_DISPATCH_TOKEN`.

| App           | Installed on                  | Permissions                                     | Set in this repository           |
| ------------- | ----------------------------- | ----------------------------------------------- | -------------------------------- |
| release       | the repositories that release | Contents, Pull requests, Issues: read and write | variable `RELEASE_APP_CLIENT_ID` |
| docs-dispatch | `SECOTRON/docs` only          | Contents: read and write                        | variable `DOCS_APP_CLIENT_ID`    |

Each app has one workload federation policy per repository (app settings, Credentials, Workload federation), with
issuer GitHub Actions and branch `main`:

| App           | Workflow file                         | Events                      | `environment` claim |
| ------------- | ------------------------------------- | --------------------------- | ------------------- |
| release       | `.github/workflows/release.yml`       | `push`                      | `release-app`       |
| docs-dispatch | `.github/workflows/docs-dispatch.yml` | `push`, `workflow_dispatch` | `docs-dispatch`     |

Change the policy together with a workflow file name, branch or environment. A run that matches no policy fails; it
does not fall back to the token. Both environments allow only `main`.
