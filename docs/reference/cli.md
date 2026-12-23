---
title: "Components and CLI"
description: "What the MSI installs, the secotron-akv-ksp command line and its exit codes."
---

| File | Installed to | Purpose |
| --- | --- | --- |
| `secotron_akv_ksp.dll` | `%windir%\System32` | The CNG Key Storage Provider, loaded by `certsvc`, `certutil`, `certreq` and any CNG client |
| `secotron-akv-ksp.exe` | `%ProgramFiles%\SECOTRON\AKV-KSP` (on `PATH`) | CLI: `install`, `uninstall [name] [--force]`, `status`, `set-secret` / `remove-secret <client id>`, `check-update`, `version` |
| `config.json` | `%ProgramData%\SECOTRON\AKV-KSP` | Your configuration. The installer creates the folder (owner Administrators; SYSTEM and Administrators only, nothing inherited) but never creates or removes the file |

Provider name: **`SECOTRON Azure Key Vault Key Storage Provider`**. `install` registers it in the
CNG KEY_STORAGE interface directly after the Microsoft Software KSP (see
[Troubleshooting](../operations/troubleshooting.md#ad-cs-setup-does-not-list-the-provider) for why the
position matters on Azure VMs) and registers the Event Log source `SECOTRON-AKV-KSP`.

`status` also reports the [`create`](configuration.md#key-creation) section and how many created
keys are recorded (`HKLM\SOFTWARE\SECOTRON\AKV-KSP\GeneratedKeys`); it checks registration and provider
order only, never `config.json` contents beyond printing an error, nor Key Vault. CLI exit codes:
`status` 0 healthy, 1 not registered, 3 hidden behind a failing provider; `check-update` 0 up to
date, 4 newer release available, 1 check failed; `install`, `uninstall`, `set-secret`,
`remove-secret` 0 done, 1 failed; 2 = usage error (unknown command or missing argument).
`set-secret` reads the secret from stdin, never from the command line.
