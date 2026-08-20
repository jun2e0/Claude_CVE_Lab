# Vulnerability Scan Report — `razorpay-payment-button` v2.4.9

- Generated: 2026-08-20 07:32:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3463ea123d0c2e975a7d0da5e4c1c6c3fa3c212e5a2dc5028c6fb12c0151d323`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 4 |

## Findings (candidates / confirmed)

### 🔶 FILE_UPLOAD — `razorpay-sdk/libs/Requests-1.7.0/library/Requests/Session.php:202` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in request (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `razorpay-sdk/libs/Requests-1.7.0/library/Requests/Hooks.php:62` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from REST-PARAM in dispatch - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `razorpay-sdk/libs/Requests-2.0.0/src/Hooks.php:91` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from REST-PARAM in dispatch - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `razorpay-sdk/libs/Requests-2.0.4/src/Hooks.php:93` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from REST-PARAM in dispatch - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          razorpay-payment-button
Version:         2.4.9
Finding:         file_upload via NO-EXT-CHECK
Status:          axis_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      no whitelist and no blacklist in this function
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
