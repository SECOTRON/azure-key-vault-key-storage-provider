---
title: "configure"
description: "secotron-akv-ksp configure: write config.json from questions or options, checked against Key Vault first."
---

`secotron-akv-ksp configure` writes [`config.json`](configuration.md) for you. It checks the
result the way the provider will, then against Key Vault with this computer's identity, shows the
change, and only then writes the file. Run it elevated.

- **No options**: it asks. Authentication, keys, renewal keys (`new_keys`), key creation,
  allowed callers, diagnostics. Enter keeps the current value, so it also edits an existing file.
- **Options**: no questions, for scripts:

```powershell
secotron-akv-ksp configure --key "SECOTRON Root CA R1=https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/<version>" --yes
```

For deployment without anyone at the server (Azure VM user data, an answers file, MSI properties):
[Unattended setup](../get-started/unattended.md).

Options change only what they name; settings they don't name, unknown ones included, stay as
they are.

| Option | Sets |
| --- | --- |
| `--key NAME=URI`, `--new-key NAME=URI`, `--remove-key NAME` | `keys` / `new_keys` (repeatable) |
| `--auth msi\|sp`, `--client-id`, `--source auto\|imds\|arc`, `--tenant-id`, `--cert-thumbprint` | `auth`. `--client-id ""` switches back to the system-assigned identity. A service principal without `--cert-thumbprint` uses the secret in LSA |
| `--allowed-caller WHO`, `--remove-allowed-caller WHO` | `allowed_callers`. A SID or an account / group name (`CONTOSO\svc-ocsp$`), stored as its SID |
| `--create "PROCESS=VAULT[;kty=RSA-HSM,EC-HSM][;prefix=P]"`, `--remove-create PROCESS` | [`create`](configuration.md#key-creation). Tags set by hand are kept |
| `--event-log`, `--audit`, `--verbose` `on\|off`; `--app-insights-stdin`, `--no-app-insights` | `diagnostics`. The connection string is read from stdin |
| `--from FILE\|azure-user-data\|azure-custom-data` | the whole configuration ([unattended setup](../get-started/unattended.md)) |
| `--replace` | start from an empty file |
| `--migrate`, `--migrate --check` | [migrate an older file](#migrating-an-older-configjson) |
| `--no-validate`, `--no-sign-test`, `--dry-run`, `--force`, `--yes` | skip the Key Vault checks, skip only the test signature, write nothing, write despite a failed check, don't ask before writing |

Secrets never go on the command line: an option with `secret` in its name is refused. In the
questions, a service principal's client secret is typed without echo and stored in LSA, as
[`set-secret`](cli.md) does.

## Checks

Per key: a token for the vault, the key (enabled, its `key_ops`), and a test signature over a
fixed digest with the key's algorithm (RS256, ES256/384/512). A decrypt-only key is not
test-decrypted. A key URI without a version gets a warning; the questions offer to pin it to the
current version. Per `create` vault: a key read (no key is created, so `keys/create` stays
untested).

```text
[OK  ] keys "SECOTRON Root CA R1": RSA 4096, test signature RS256
[FAIL] keys "BrokenKey": key not found: https://kv-pki.vault.azure.net/keys/no-such-key
```

Test signatures show in the vault's logs, and failures log the usual provider events
([Events](events.md)).

## Writing

The new file is written next to the old one, inherits the folder's permissions (checked like the
provider checks them), is flushed, and replaces `config.json` in one rename. The previous file is
kept as `config.json.bak-<UTC time>` in the same folder. Permissions are never changed: an
unprotected folder or file is refused with the `icacls` commands that fix it. Then `configure`
shows [`status`](cli.md). Restart services that use the provider (`Restart-Service certsvc`).

## Migrating an older config.json

`configure --migrate` brings a file from an older version, or edited by hand, to the current form,
then checks and writes it like any other change (diff, backup):

- The older top-level `managed_identity_client_id` becomes an `auth` block.
- Settings the provider ignores (event 101): a close misspelling of a known one is renamed
  (`allowed_caller` → `allowed_callers`, `diagnostics.verbos` → `verbose`); anything else is
  removed, since it had no effect.
- Key URIs without a version are pinned to the current version (needs Key Vault; skipped with
  `--no-validate`).

Run without options, `configure` offers the same fixes first. For a compliance script:

```powershell
secotron-akv-ksp configure --migrate --check   # exit 6: config.json needs migrating
```

## Exit codes

| Exit code | Meaning |
| --- | --- |
| 0 | written, or nothing to change |
| 5 | a Key Vault check failed: nothing written (written with `--force`) |
| 6 | `--migrate --check`: config.json needs migrating |
| 1 | error (not elevated, unprotected folder, invalid result) |
| 2 | usage (unknown option, missing value, no options without a terminal) |
