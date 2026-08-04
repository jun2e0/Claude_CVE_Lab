# Vulnerability Scan Report — `ukr-to-lat` v1.3.5

- Generated: 2026-08-04 12:20:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7a9f5c7975fab0c5bbc0a08cdfb9817eb14ec693764cd3d0619a03a5543cd8f2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 SQL_INJECTION — `ukr-to-lat.php:53` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $term reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ukr-to-lat
Version:         1.3.5
Finding:         sql_injection via $wpdb->query
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $term = $is_term ? $wpdb->get_var("SELECT slug FROM {$wpdb->terms} WHERE name = 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
