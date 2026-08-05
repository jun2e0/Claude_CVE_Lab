# Vulnerability Scan Report — `wp-rest-api-log` v1.7.2

- Generated: 2026-08-05 04:36:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8e13f58a15c3739a87fe26ae253014aa15e4bb482b7967d498f2373269a7246e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `includes/settings/class-wp-rest-api-log-settings-general.php:163` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss_db_notice is [NO-GUARD | CRITICAL] with guard=wp_ajax_wp-rest-api-log-db-notice-dismiss and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-rest-api-log
Version:         1.7.2
Finding:         broken_access_control via arbitrary option NAME
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      delete_option( $key );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
