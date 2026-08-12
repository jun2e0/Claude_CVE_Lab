# Vulnerability Scan Report — `dco-insert-analytics-code` v1.1.3

- Generated: 2026-08-12 02:24:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `52fe365e5c362cf34310ed2a1c356d696d55db2f79239246e44b8d7c66cb87ff`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 XSS — `class-dco-iac.php:110` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=before_head)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `class-dco-iac.php:144` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=before_body)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          dco-insert-analytics-code
Version:         1.1.3
Finding:         xss via echo
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo apply_filters( 'dco_iac_insert_before_head', $this->get_option( 'before_hea
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
