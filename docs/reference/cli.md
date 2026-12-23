---
title: "Components and CLI"
description: "What the MSI installs, the secotron-akv-ksp command line and its exit codes."
---

What the MSI installs and what the `secotron-akv-ksp` command does.

| File | Installed to | Purpose |
| --- | --- | --- |
| `secotron_akv_ksp.dll` | `%windir%\System32` | The CNG Key Storage Provider, loaded by `certsvc`, `certutil`, `certreq` and any CNG client |
| `secotron-akv-ksp.exe` | `%ProgramFiles%\SECOTRON\AKV-KSP` (on `PATH`) | CLI: `install`, `uninstall [name] [--force]`, `status`, [`configure`](configure.md), `set-secret` / `remove-secret <client id>`, `check-update`, `version` |
| `config.json` | `%ProgramData%\SECOTRON\AKV-KSP` | Your configuration, written by hand or by [`configure`](configure.md). The installer creates the folder (owner Administrators; SYSTEM and Administrators only, nothing inherited) but never creates or removes the file |

Provider name: **`SECOTRON Azure Key Vault Key Storage Provider`**. `install` registers it in the
CNG KEY_STORAGE interface directly after the Microsoft Software KSP (on Azure VMs the position
matters, see [Troubleshooting](../operations/troubleshooting.md#ad-cs-setup-does-not-list-the-provider))
and registers the Event Log source `SECOTRON-AKV-KSP`.

| Command | Exit codes | Notes |
| --- | --- | --- |
| `status` | 0 healthy, 1 not registered, 3 hidden behind a failing provider | Checks registration and provider order only: not `config.json` contents (beyond printing an error), not Key Vault. Also reports the [`create`](configuration.md#key-creation) section and how many created keys are recorded (`HKLM\SOFTWARE\SECOTRON\AKV-KSP\GeneratedKeys`) |
| `configure` | 0 written or unchanged, 5 a Key Vault check failed (nothing written), 6 `--migrate --check`: migration needed, 1 failed | [configure](configure.md) |
| `check-update` | 0 up to date, 4 newer release available, 1 check failed | |
| `install`, `uninstall`, `set-secret`, `remove-secret` | 0 done, 1 failed | `set-secret` reads the secret from stdin, never from the command line |
| any | 2 usage error (unknown command or missing argument) | |
