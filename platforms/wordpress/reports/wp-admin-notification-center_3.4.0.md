# Vulnerability Scan Report — `wp-admin-notification-center` v3.4.0

- Generated: 2026-10-03 02:33:20Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9ba207a118bacc5e08926c00619464ac97d584e6ae1aa43d92ced0de7cfa0e0a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `src/Controllers/Notices.php:21` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler saveNotice is [NO-GUARD | HIGH] with guard=wp_ajax_save_notices and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-admin-notification-center
Version:         3.4.0
Finding:         broken_access_control via direct SQL write
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $wpdb->insert($tableName, $data);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
