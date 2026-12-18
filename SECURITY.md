# Security Policy

This project sits in the signing path of a certificate authority, so security reports are
taken seriously.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Email
[support@secotron.eu](mailto:support@secotron.eu) with:

- what you found and the impact you expect,
- the version (`secotron-akv-ksp version`) and Windows Server build,
- steps or a configuration that reproduce it.

You will get an acknowledgement, and a fix or a mitigation plan as soon as it has been
assessed. Please allow time for a fix before disclosing publicly.

## What is in scope

- The provider DLL (`secotron_akv_ksp.dll`) and its CNG entry points.
- The `secotron-akv-ksp` command-line tool and the GUI.
- The Key Vault REST client, token handling and configuration parsing.

Private keys never leave Azure Key Vault; a finding that lets a caller read, export or
redirect key material, or sign with a key the caller was not meant to use, is the most
serious kind.
