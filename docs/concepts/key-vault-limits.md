---
title: "Key Vault limits, retries and queueing"
description: "Key Vault service limits, what happens on throttling or failure, and whether your workload fits."
---

Does your signing volume fit, and what happens when Key Vault throttles or fails? **Typical CAs
never get near the limit**: one certificate or CRL is one `sign` call (token and public key cached
5 minutes).

## Limits

Per vault, per region, per **10 seconds** ([Microsoft](https://learn.microsoft.com/azure/key-vault/general/service-limits));
5× that across a subscription:

| Key type | Premium / HSM key | Standard / software key |
| --- | ---: | ---: |
| RSA 2048, EC P-256/384/521 | 2,000 | 4,000 |
| RSA 3072 | 500 | 1,000 |
| RSA 4096 | 250 | 500 |

## Typical workloads

| Scenario | Signatures | Peak rate | vs. tightest limit (RSA-4096 HSM, 25/s) |
| --- | --- | --- | --- |
| Offline root: a few sub-CA certs + CRLs per year | ~10 / year | — | 0 % |
| Issuing CA, 5,000 users, auto-enrolment, hourly CRL + delta | ~10k / day | a few / s at logon peaks | < 20 % |
| Big issuing CA, 100,000 certs / day | ≈ 1.2 / s | tens / s on bursts | bursts only → retried |
| Mass re-issuance (50k certs at once), RSA-4096 HSM | 50k | as fast as AD CS can | **will throttle** → paced by retries; use RSA-2048/EC or several CAs |

## Throttling (HTTP 429) and failures (5xx, network)

![Retries and throttling: a sign call that gets 200 returns the signature; 401 refreshes the token once and retries; 429, 5xx or network errors retry with backoff up to 4 attempts, then the signature fails with event 201 or 200; Key Vault limits per vault per 10 seconds: 2,000 / 4,000 for RSA 2048 and EC, 500 / 1,000 for RSA 3072, 250 / 500 for RSA 4096 (HSM / software)](../diagrams/retry-throttling.light.svg#gh-light-mode-only)
![Retries and throttling: a sign call that gets 200 returns the signature; 401 refreshes the token once and retries; 429, 5xx or network errors retry with backoff up to 4 attempts, then the signature fails with event 201 or 200; Key Vault limits per vault per 10 seconds: 2,000 / 4,000 for RSA 2048 and EC, 500 / 1,000 for RSA 3072, 250 / 500 for RSA 4096 (HSM / software)](../diagrams/retry-throttling.dark.svg#gh-dark-mode-only)

- **No client-side queue**: AD CS calls synchronously; its own request processing is the queue.
- Up to **4 attempts**; waits: `Retry-After` (capped at 10 s), else 250 ms → 500 ms → 1 s.
  Connect timeout 5 s, 20 s per attempt. A 401 refreshes the token once.
- **45 s per operation in total** (token and backoff included): an outage fails a request in
  bounded time instead of stalling the CA. Concurrent signers share one token refresh.
- Event **201** (throttled) / **200** (unreachable), at most one per minute.
- If all attempts fail, the request fails (resubmit with `certutil -resubmit`); CRL publication
  retries on the next cycle.
