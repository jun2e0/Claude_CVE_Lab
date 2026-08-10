# Vulnerability Scan Report — `sidebar-manager-light` v1.18

- Generated: 2026-08-10 05:00:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `08307d1683c4e925ec2d9277de42a27b3b8f214043ba7f96b3c346810743daa9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 PHP_OBJECT_INJECTION — `include/otw_components/otw_functions/otw_functions.php:596` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `READ-REQUEST`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: READ-REQUEST from - reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          sidebar-manager-light
Version:         1.18
Finding:         php_object_injection via READ-REQUEST
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $value = unserialize( urldecode( $value ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
