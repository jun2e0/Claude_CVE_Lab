# Vulnerability Scan Report — `page-views-count` v2.9.2

- Generated: 2026-08-12 04:29:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a26611ed066f8976c1eac8cee29db8432c53e63a9ee108c974db583e4c5fa883`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `src/api/pvc-api.php:30` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler pvc_increase_ajax is [PUBLIC | HIGH] with guard=pvc_stats_counter and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          page-views-count
Version:         2.9.2
Finding:         broken_access_control via direct SQL write
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $results = $wpdb->query( $wpdb->prepare( "UPDATE ". $wpdb->prefix . "pvc_total S
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
