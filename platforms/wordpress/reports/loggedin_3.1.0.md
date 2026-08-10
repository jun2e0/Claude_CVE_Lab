# Vulnerability Scan Report — `loggedin` v3.1.0

- Generated: 2026-08-10 00:34:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `214b43601642cd9b727dcf0f792075ea7ed7f82a266267e675201e2d34fe571f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 PHP_OBJECT_INJECTION — `includes/setup/class-upgrader.php:121` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=loggedin_review_time, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          loggedin
Version:         3.1.0
Finding:         php_object_injection via WRITER
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option( 'loggedin_review_time', $legacy_time );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
