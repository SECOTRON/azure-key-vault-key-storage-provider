---
title: "CA naming convention"
description: "The CA and Key Vault key naming scheme used throughout these docs."
---

![CA naming: organisation, role, CA, type letter and generation, as in SECOTRON IM SSL CA X1 with the Key Vault key secotron-im-ssl-ca-x1; type letters R root, X issuing, S SSL interception, U user; SECOTRON Root CA R1 signs the issuing CAs](../diagrams/ca-naming.light.svg#gh-light-mode-only)
![CA naming: organisation, role, CA, type letter and generation, as in SECOTRON IM SSL CA X1 with the Key Vault key secotron-im-ssl-ca-x1; type letters R root, X issuing, S SSL interception, U user; SECOTRON Root CA R1 signs the issuing CAs](../diagrams/ca-naming.dark.svg#gh-dark-mode-only)

*Example hierarchy with CA names and their Key Vault key names.*

The key container name is the CA name: AD CS uses it for the CA certificate subject, the
registry, the database and the CRL file names. We recommend the widely used scheme

> **`<Organisation> <Role> CA <Type letter><Generation>`**

| Example | Meaning |
| --- | --- |
| `SECOTRON Root CA R1` | Root CA, generation 1 (`R2` after a root key replacement) |
| `SECOTRON IM SSL CA X1` | Intermediate (issuing) CA for TLS server certificates, generation 1 |
| `SECOTRON SSL Interception CA S1` | Subordinate CA used by a TLS-inspection proxy |
| `SECOTRON User CA U1` | Issuing CA for user / S/MIME certificates |

The letter-plus-number suffix is the convention public CAs use to tell **instances and types**
apart (for example Let's Encrypt's `R10`/`E5`, ISRG `Root X1`, GlobalSign `R3`/`R6`): the letter
names the type or key family, the number the generation. A **new generation** (`R1` → `R2`) is a
new CA: a new name, its own certificate chain and CRLs, distributed as a new trust anchor. Key
Vault key names use the lower-case dashed form: `secotron-root-ca-r1`, `secotron-im-ssl-ca-x1`.

**Renewing** a CA with a new key is not a new generation: the CA keeps its name
(`SECOTRON Root CA R1`) and AD CS appends an index to its internal names only: the key
container `SECOTRON Root CA R1(1)` and the CRL file `SECOTRON Root CA R1(1).crl`. Name the Key
Vault key after it: `secotron-root-ca-r1-k1`.
