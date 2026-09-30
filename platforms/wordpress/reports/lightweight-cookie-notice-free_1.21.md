# Vulnerability Scan Report — `lightweight-cookie-notice-free` v1.21

- Generated: 2026-09-30 10:39:15Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f5563330611d3342f69c2fd57f5fa1e8c7bdf0c187fff4dd1aa963172133ac15`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `class-daextlwcnf-ajax.php:131` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler daextlwcnf_save_consent_log is [PUBLIC | HIGH] with guard=daextlwcnf and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          lightweight-cookie-notice-free
Version:         1.21
Finding:         broken_access_control via direct SQL write
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $query_result = $wpdb->query(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
