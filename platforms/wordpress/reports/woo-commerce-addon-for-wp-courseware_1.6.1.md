# Vulnerability Scan Report — `woo-commerce-addon-for-wp-courseware` v1.6.1

- Generated: 2026-12-10 10:03:03Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4d81c7867848535e03c1e1951e363c0b448336cacf477cec9625b736f195397f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/class-wpcw-wc-membership.php:287` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpcw-wc-membership.php
+++ b/includes/class-wpcw-wc-membership.php
@@ -287 +287 @@
+// FIX: esc_html( $location_url )   /* or esc_attr / wp_kses_post depending on context */
 document.location.href = "<?php echo $location_url; ?>";
```

## Cross-verified false positives

### ⚫ SQLI — `includes/class-wpcw-wc-members.php:360` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpcw-wc-members.php
+++ b/includes/class-wpcw-wc-members.php
@@ -360 +360 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 			$result     = $wpdb->get_col( $wpdb->prepare( "SELECT course_id FROM $wpcwdb->map_member_levels WHERE member_level_id = %s", $levelID ) ); // phpcs:ignore WordPress.NamingConventions.ValidVariableName, WordPress.DB.PreparedSQL.NotPrepared
```

---

```
======================================
Round Summary

Target:          woo-commerce-addon-for-wp-courseware
Version:         1.6.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      document.location.href = "<?php echo $location_url; ?>";
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
