# Vulnerability Scan Report — `abovewp-bulgarian-eurozone` v2.3.0

- Generated: 2026-08-12 09:04:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c4b28d6a6c3e2abcb8f5ca795b514f2b98e0ae8c1f2cd5cbf623c175b02311fb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 4 |

## Findings (candidates / confirmed)

### 🔶 RCE — `abovewp-bulgarian-eurozone.php:973` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from STORED(2nd-order) in replace_inline_tax_amounts - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `abovewp-bulgarian-eurozone.php:987` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from STORED(2nd-order) in replace_inline_tax_amounts - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `abovewp-bulgarian-eurozone.php:1003` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from STORED(2nd-order) in replace_inline_tax_amounts - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `abovewp-bulgarian-eurozone.php:1017` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from STORED(2nd-order) in replace_inline_tax_amounts - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          abovewp-bulgarian-eurozone
Version:         2.3.0
Finding:         rce via callable injection
Status:          axis_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $modified_content = preg_replace_callback($price_pattern, function($price_matche
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
