# Vulnerability Scan Report — `provesource` v4.0.1

- Generated: 2026-08-12 08:36:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `02b3a265f7f0641551268bd7848e75531dd68d3eba340a52964289a580354654`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 AUTH_BYPASS — `provesrc.php:130` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from UNSLASHED-REQUEST in provesrc_admin_init - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          provesource
Version:         4.0.1
Finding:         auth_bypass via secret compared with != not hash_equals
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $sendOrders = $previousApiKey !== $newApiKey || $previousWebhookSecret !== $newW
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
