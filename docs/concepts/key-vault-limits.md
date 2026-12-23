---
title: "Key Vault limits, retries and queueing"
description: "Key Vault service limits, what happens on throttling or failure, and whether your workload fits."
---

![Retries and throttling: a sign call that gets 200 returns the signature; 401 refreshes the token once and retries; 429, 5xx or network errors retry with backoff up to 4 attempts, then the signature fails with event 201 or 200; Key Vault limits per vault per 10 seconds: 2,000 / 4,000 for RSA 2048 and EC, 500 / 1,000 for RSA 3072, 250 / 500 for RSA 4096 (HSM / software)](../diagrams/retry-throttling.light.svg#gh-light-mode-only)
![Retries and throttling: a sign call that gets 200 returns the signature; 401 refreshes the token once and retries; 429, 5xx or network errors retry with backoff up to 4 attempts, then the signature fails with event 201 or 200; Key Vault limits per vault per 10 seconds: 2,000 / 4,000 for RSA 2048 and EC, 500 / 1,000 for RSA 3072, 250 / 500 for RSA 4096 (HSM / software)](../diagrams/retry-throttling.dark.svg#gh-dark-mode-only)

*What happens to one signature on 200, 401, 429, 5xx or a network error.*

Service limits, per vault, per region, per **10 seconds** ([Microsoft](https://learn.microsoft.com/azure/key-vault/general/service-limits)):

| Key type | Premium / HSM key | Standard / software key |
| --- | ---: | ---: |
| RSA 2048, EC P-256/384/521 | 2,000 | 4,000 |
| RSA 3072 | 500 | 1,000 |
| RSA 4096 | 250 | 500 |

Across all vaults of a subscription the limit is 5× the per-vault value. A token is cached and
the public key is cached for 5 minutes, so **one certificate or CRL = one Key Vault `sign` call**.

**Do typical CAs get near the limit? No.**

| Scenario | Signatures | Peak rate | vs. tightest limit (RSA-4096 HSM, 25/s) |
| --- | --- | --- | --- |
| Offline / standalone root: a few sub-CA certs + CRL per year | ~10 / year | — | 0 % |
| Issuing CA, 5,000 users, auto-enrolment, CRL every hour + delta | ~10k / day | burst of a few / s at logon peaks | < 20 % |
| Big issuing CA, 100,000 certs / day | 100k / day ≈ 1.2 / s | tens / s on bursts | possible only on bursts → retried |
| Mass re-issuance (e.g. 50k certs in one go) on RSA-4096 HSM | 50k | as fast as AD CS can | **will throttle** → paced by retries; use RSA-2048/EC or several CAs |

**What happens when Key Vault throttles (HTTP 429) or fails (5xx, network):**

- There is **no client-side queue**: AD CS calls the provider synchronously and the provider
  blocks that calling thread until Key Vault answers. AD CS's own request processing is the queue.
- Up to **4 attempts** per call. Waits: `Retry-After` from Key Vault (capped at 10 s), otherwise
  exponential 250 ms → 500 ms → 1 s. Connect timeout 5 s, overall 20 s per attempt.
- **45 s per operation in total**, token fetch and backoff included, so an outage fails a request
  in bounded time instead of stalling the CA service. Concurrent signers share one token refresh
  and never wait past their own deadline.
- A 401 refreshes the token once and retries.
- Event **201** (throttled) / **200** (unreachable) is logged, rate-limited to one per minute.
- When all attempts fail, the signature fails: AD CS marks the request failed (it can be
  resubmitted with `certutil -resubmit`) or retries CRL publication on its next cycle.
