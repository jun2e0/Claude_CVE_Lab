# Vulnerability Scan Report — `wp-remote-users-sync` v2.1.5

- Generated: 2026-08-04 07:32:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0c4001942c40d16ec397595af9c78235ac4fe40374e2d7c8927c4a40aee3dc30`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `inc/class-wprus-logger.php:167` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler clear_logs_async is [NO-GUARD | HIGH] with guard=wp_ajax_wprus_clear_logs and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-remote-users-sync
Version:         2.1.5
Finding:         broken_access_control via direct SQL write
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $wpdb->query( "TRUNCATE TABLE $table;" ); // phpcs:ignore WordPress.DB.PreparedS
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
