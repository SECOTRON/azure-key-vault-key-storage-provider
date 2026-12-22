# Security Policy

This project sits in the signing path of a certificate authority, so security reports are
taken seriously.

## Supported versions

| Version | Supported |
| --- | --- |
| Latest release | ✅ fixes are released as a new version |
| Older releases | ❌ upgrade to the latest release |
| `main` (unreleased) | best effort |

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Either:

- use GitHub's **private vulnerability reporting**: *Security* tab → *Report a vulnerability*
  ([direct link](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/security/advisories/new)), or
- email [support@secotron.eu](mailto:support@secotron.eu).

Include:

- what you found and the impact you expect,
- the version (`secotron-akv-ksp version`) and Windows Server build,
- steps or a configuration that reproduce it.

**Response targets**: acknowledgement within 3 business days, an assessment within 10 business
days, and a fix or mitigation plan for confirmed issues as soon as possible (critical issues are
prioritised over everything else). Please allow time for a fix before disclosing publicly; we
will credit you in the advisory unless you prefer otherwise.

## What is in scope

- The provider DLL (`secotron_akv_ksp.dll`) and its CNG entry points.
- The `secotron-akv-ksp` command-line tool and the MSI installer.
- The Key Vault REST client, token handling, configuration parsing and protection.

Private keys never leave Azure Key Vault; a finding that lets a caller read, export or
redirect key material, or sign with a key the caller was not meant to use, is the most
serious kind. The limits the design accepts (for example, code running as SYSTEM on the CA
server) are listed in the [security model](https://docs.secotron.eu/ksp/security/security-model/).
