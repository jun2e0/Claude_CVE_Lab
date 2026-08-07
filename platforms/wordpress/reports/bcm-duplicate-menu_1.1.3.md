# Vulnerability Scan Report — `bcm-duplicate-menu` v1.1.3

- Generated: 2026-08-07 09:53:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d81450207c71dfa12a2d2c289f1cb5d444576e5a5b97147c6ecf1087b0c5e24e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `bcm-duplicate-menu.php:80` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/bcm-duplicate-menu.php
+++ b/bcm-duplicate-menu.php
@@ -80 +80 @@
+                            // FIX: esc_html( $duplicate )   /* or esc_attr / wp_kses_post depending on context */
                             window.location.replace("<?php echo admin_url('nav-menus.php?action=edit&menu='.$duplicate); ?>");
```

### 🔶 SQL_INJECTION — `bcm-duplicate-menu.php:140` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $metakey_query_results reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          bcm-duplicate-menu
Version:         1.1.3
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      window.location.replace("<?php echo admin_url('nav-menus.php?action=edit&menu='.
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
