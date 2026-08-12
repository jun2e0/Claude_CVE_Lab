# Vulnerability Scan Report — `wps-menu-exporter` v1.3.7.2

- Generated: 2026-08-12 00:35:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `97c74421ca590d2e4e70694a0aa81ceb597518e323b5daaa867e7511077bfc97`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 SQL_INJECTION — `classes/plugin.php:85` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $post_ids reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wps-menu-exporter
Version:         1.3.7.2
Finding:         sql_injection via $wpdb->query
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $post_ids = $wpdb->get_col( "SELECT ID FROM {$wpdb->posts} WHERE $where" );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
