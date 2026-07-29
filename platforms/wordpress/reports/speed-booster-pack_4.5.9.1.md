# Vulnerability Scan Report — `speed-booster-pack` v4.5.9.1

- Generated: 2026-07-29 01:31:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `25462d87033bf3a515bfa18f961607ad2dd7daa49c6512874842d3a5c8f726c4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `includes/classes/class-sbp-notice-manager.php:81` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-sbp-notice-manager.php
+++ b/includes/classes/class-sbp-notice-manager.php
@@ -81 +81 @@
+					// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<div class="notice sbp-notice notice-' . $type . ' ' . ( $is_dismissible ? 'is-dismissible' : null ) . '" data-notice-action="' . $action . '" data-notice-id="' . $id . '">' . $text . '</div>';
```

## Cross-verified false positives

### ⚫ SQLI — `includes/classes/class-sbp-database-optimizer.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-sbp-database-optimizer.php
+++ b/includes/classes/class-sbp-database-optimizer.php
@@ -56 +56 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $wpdb->prepare('ALTER TABLE %1$s ENGINE=INNODB', $table_name ) );
```

---

```
======================================
Round Summary

Target:          speed-booster-pack
Version:         4.5.9.1
Finding:         xss via echo
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      echo '<div class="notice sbp-notice notice-' . $type . ' ' . ( $is_dismissible ?
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
