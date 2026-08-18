# Vulnerability Scan Report — `plugin-activation-tracker` v3.6

- Generated: 2026-08-18 02:23:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `938d6eda2178bc6382c0d9b426574989e8078754e87106df15ca56cb657734dc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 SQL_INJECTION — `plugin-activation-tracker.php:444` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $timestamp reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          plugin-activation-tracker
Version:         3.6
Finding:         sql_injection via $wpdb->query
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $wpdb->query("DELETE FROM " . $wpdb->prefix . "pat_plugin_status WHERE timestamp
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
