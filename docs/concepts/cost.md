---
title: "Cost: HSM appliance vs Key Vault"
description: "Indicative cost of a network HSM pair, Managed HSM and Key Vault keys."
---

What one CA key costs per year on an HSM appliance, Managed HSM or Key Vault. Indicative: Azure
USD list prices (West Europe), appliance prices in EUR, excluding VAT; check the
[Azure pricing calculator](https://azure.microsoft.com/pricing/calculator/?service=key-vault) for
your region and currency.

| Option | One-off | Yearly (one CA key) | Notes |
| --- | ---: | ---: | --- |
| On-prem network HSM (e.g. Thales Luna, Entrust nShield) | ~€25k–€60k for a redundant pair ³ | ~€5k–€15k support + datacentre + specialist time | Hardware refresh every 5–7 years |
| Azure Managed HSM | — | ≈ $28k (≈ $3.20 / h per pool) | Single tenant, FIPS 140-3 Level 3 |
| **Key Vault Premium, HSM key** (RSA 2048) | — | **≈ $12** (≈ $1 / month) + ≈ $0.03 per 10k signatures | FIPS 140 Level 3 HSM |
| **Key Vault Premium, HSM key** (RSA 3072/4096, EC) | — | **≈ $60** (≈ $5 / month) + operations | |
| Key Vault Standard, software key | — | ≈ $0.03 per 10k operations | FIPS 140 Level 1 |

³ No public list prices; range from published reseller quotes and our experience.

**Saving**: for a typical company PKI (one root, one or two issuing CAs), a few hundred euros a
year on Key Vault Premium against tens of thousands for an HSM pair. If that helps you, please
[sponsor the project](https://github.com/sponsors/thomasgeens) with a small part of the
difference (invoice on request: [support@secotron.eu](mailto:support@secotron.eu)).
