---
title: "Network: private endpoints, firewalls, proxies"
description: "Private endpoints, vault firewalls, HTTPS proxies and TLS inspection."
---

![Private endpoint: the CA VM in the PKI subnet signs through a private endpoint to Key Vault, whose public endpoint is closed; the private DNS zone privatelink.vaultcore.azure.net resolves the vault; an on-premises CA comes in over VPN or ExpressRoute with its DNS forwarded to a DNS Private Resolver; an optional HTTPS proxy reaches Entra ID](../diagrams/private-endpoint.light.svg#gh-light-mode-only)
![Private endpoint: the CA VM in the PKI subnet signs through a private endpoint to Key Vault, whose public endpoint is closed; the private DNS zone privatelink.vaultcore.azure.net resolves the vault; an on-premises CA comes in over VPN or ExpressRoute with its DNS forwarded to a DNS Private Resolver; an optional HTTPS proxy reaches Entra ID](../diagrams/private-endpoint.dark.svg#gh-dark-mode-only)

*Private endpoint, private DNS zone, optional on-premises CA and HTTPS proxy.*

Nothing here is specific to the provider, but our VM tests use a public vault: private
endpoints, firewalls, proxies and TLS inspection are not validated on real infrastructure yet
([testers wanted](../testers-wanted.md)).

- **Private endpoints.** The provider just resolves `<vault>.vault.azure.net`; with a private
  endpoint and the `privatelink.vaultcore.azure.net` private DNS zone linked to the VNet (or a
  conditional forwarder on-premises) that resolves to the private IP. Managed HSM uses
  `privatelink.managedhsm.azure.net`.
- Vault firewall: allow the private endpoint (and disable public access), or the server's
  public egress IP.
- **Proxy**: set the system environment variables `HTTPS_PROXY` (and `NO_PROXY`), then restart
  `certsvc`. WinHTTP / IE proxy settings are not used. IMDS and the Azure Arc agent are always reached
  directly.
- **Proxy credentials** in `HTTPS_PROXY` are readable by every process and user on the server:
  prefer a proxy that authenticates the machine (or allowlists the CA's address).
- **TLS inspection**: TLS uses SChannel and the Windows certificate store, so an inspection CA
  trusted by the machine is trusted here too. Better: exclude the Key Vault and sign-in hosts from
  inspection, since the inspecting device otherwise sees the bearer tokens.
- **On-premises CA with a private endpoint**: add a conditional forwarder for `vault.azure.net`
  (and `managedhsm.azure.net`) to an Azure DNS Private Resolver inbound endpoint, so the vault
  name resolves to the private IP.
- Redirects are never followed, so a bearer token cannot be sent to another host.
