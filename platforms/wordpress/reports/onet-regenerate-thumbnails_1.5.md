# Vulnerability Scan Report — `onet-regenerate-thumbnails` v1.5

- Generated: 2026-08-11 22:39:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bc44dfb3f553496f41cd947028e7cfac5d15428968032f8ce7c795d3af7606cb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🟠 SQLI — `onet-regen-thumbnails.php:399` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/onet-regen-thumbnails.php
+++ b/onet-regen-thumbnails.php
@@ -399 +399 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $ids_raw )   /* never interpolate raw */
 $ids_raw = $wpdb->get_results($ids_sql);
```

### 🔶 SQL_INJECTION — `onet-regen-thumbnails.php:399` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $ids_raw reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          onet-regenerate-thumbnails
Version:         1.5
Finding:         sqli via wpdb->get_results
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $ids_raw = $wpdb->get_results($ids_sql);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
