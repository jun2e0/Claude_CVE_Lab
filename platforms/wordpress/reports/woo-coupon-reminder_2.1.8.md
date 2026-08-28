# Vulnerability Scan Report — `woo-coupon-reminder` v2.1.8

- Generated: 2026-08-28 00:30:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ddabef109c0673e1874e04669149266c45437dd0770233096d4139195de14f0b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 SQL_INJECTION — `admin/partials/woo-coupon-reminder-statistics.php:106` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $total_items reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woo-coupon-reminder
Version:         2.1.8
Finding:         sql_injection via $wpdb->query
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $total_items = $wpdb->get_var( "SELECT COUNT(id) FROM $table_name" ); // phpcs:i
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
