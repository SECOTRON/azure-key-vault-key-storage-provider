---
title: "CA naming convention"
description: "The CA and Key Vault key naming scheme used throughout these docs."
---

The naming scheme these docs use for CAs and their Key Vault keys. The key container name is the
CA name: AD CS uses it for the certificate subject, registry, database and CRL file names.

> **`<Organisation> <Role> CA <Type letter><Generation>`**

![CA naming: organisation, role, CA, type letter and generation, as in SECOTRON IM SSL CA X1 with the Key Vault key secotron-im-ssl-ca-x1; type letters R root, X issuing, S SSL interception, U user; SECOTRON Root CA R1 signs the issuing CAs](../diagrams/ca-naming.light.svg#gh-light-mode-only)
![CA naming: organisation, role, CA, type letter and generation, as in SECOTRON IM SSL CA X1 with the Key Vault key secotron-im-ssl-ca-x1; type letters R root, X issuing, S SSL interception, U user; SECOTRON Root CA R1 signs the issuing CAs](../diagrams/ca-naming.dark.svg#gh-dark-mode-only)

*Example hierarchy with CA names and their Key Vault key names.*

| Example | Meaning |
| --- | --- |
| `SECOTRON Root CA R1` | Root CA, generation 1 (`R2` after a root key replacement) |
| `SECOTRON IM SSL CA X1` | Intermediate (issuing) CA for TLS server certificates, generation 1 |
| `SECOTRON SSL Interception CA S1` | Subordinate CA used by a TLS-inspection proxy |
| `SECOTRON User CA U1` | Issuing CA for user / S/MIME certificates |

- **Key Vault key names**: lower-case, dashed: `secotron-root-ca-r1`, `secotron-im-ssl-ca-x1`.
- **New generation** (`R1` → `R2`): a new CA with a new name, its own chain and CRLs, distributed
  as a new trust anchor.
- **Renewal with a new key** is not a new generation: the CA keeps its name and AD CS appends an
  index to its internal names only (key container `SECOTRON Root CA R1(1)`, CRL file
  `SECOTRON Root CA R1(1).crl`). Name the Key Vault key after it: `secotron-root-ca-r1-k1`.

<details>
<summary>Why a letter plus a number</summary>

Public CAs use the suffix to tell **instances and types** apart (Let's Encrypt `R10`/`E5`, ISRG
`Root X1`, GlobalSign `R3`/`R6`): the letter names the type or key family, the number the
generation.

</details>
