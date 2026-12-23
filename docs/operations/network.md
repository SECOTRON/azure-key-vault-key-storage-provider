---
title: "Network: private endpoints, firewalls, proxies"
description: "Private endpoints, vault firewalls, HTTPS proxies and TLS inspection."
---

How to reach Key Vault from a locked-down network. Nothing here is provider-specific, and it is not
yet validated on real infrastructure: our VM tests use a public vault
([testers wanted](../testers-wanted.md)).

![Private endpoint: the CA VM in the PKI subnet signs through a private endpoint to Key Vault, whose public endpoint is closed; the private DNS zone privatelink.vaultcore.azure.net resolves the vault; an on-premises CA comes in over VPN or ExpressRoute with its DNS forwarded to a DNS Private Resolver; an optional HTTPS proxy reaches Entra ID](../diagrams/private-endpoint.light.svg#gh-light-mode-only)
![Private endpoint: the CA VM in the PKI subnet signs through a private endpoint to Key Vault, whose public endpoint is closed; the private DNS zone privatelink.vaultcore.azure.net resolves the vault; an on-premises CA comes in over VPN or ExpressRoute with its DNS forwarded to a DNS Private Resolver; an optional HTTPS proxy reaches Entra ID](../diagrams/private-endpoint.dark.svg#gh-dark-mode-only)

*Private endpoint, private DNS zone, optional on-premises CA and HTTPS proxy.*

| Topic | What to do |
| --- | --- |
| Private endpoint | The provider resolves `<vault>.vault.azure.net`; link the `privatelink.vaultcore.azure.net` private DNS zone to the VNet (Managed HSM: `privatelink.managedhsm.azure.net`) |
| On-premises CA | Conditional forwarder for `vault.azure.net` (and `managedhsm.azure.net`) to an Azure DNS Private Resolver inbound endpoint |
| Vault firewall | Allow the private endpoint (and disable public access), or the server's public egress IP |
| Proxy | System environment variables `HTTPS_PROXY` (and `NO_PROXY`), then restart `certsvc`. WinHTTP / IE settings are ignored; IMDS and the Azure Arc agent are always reached directly |
| Proxy credentials | Credentials in `HTTPS_PROXY` are readable by every process and user: prefer a proxy that authenticates the machine or allowlists the CA |
| TLS inspection | SChannel and the Windows store are used, so a machine-trusted inspection CA works. Better: exclude the Key Vault and sign-in hosts, or the device sees the bearer tokens |

Redirects are never followed, so a bearer token cannot go to another host.
