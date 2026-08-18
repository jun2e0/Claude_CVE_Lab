# Vulnerability Scan Report — `wp-post-redirect` v2.2

- Generated: 2026-08-18 10:50:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bade23c9fe516344f455a951682efae50b0af471ce8a1d0191ed9e01839356d7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### ⚪ XSS — `includes/class-wp-post-redirect-admin.php:503` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-post-redirect-admin.php
+++ b/includes/class-wp-post-redirect-admin.php
@@ -503 +503 @@
+                // FIX: esc_html( $blank )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<td style="text-align:center;">' . $blank . '</td>';
```

### ⚪ XSS — `includes/class-wp-post-redirect-admin.php:504` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-post-redirect-admin.php
+++ b/includes/class-wp-post-redirect-admin.php
@@ -504 +504 @@
+                // FIX: esc_html( $nofollow )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<td style="text-align:center;">' . $nofollow . '</td>';
```

## Cross-verified false positives

### ⚫ XSS — `includes/class-wp-post-redirect-admin.php:199` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-post-redirect-admin.php
+++ b/includes/class-wp-post-redirect-admin.php
@@ -199 +199 @@
+                        // FIX: esc_html( $blank )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="checkbox" name="<?php echo esc_attr( WP_Post_Redirect::META_TARGET_BLANK ); ?>" value="1" <?php checked( $blank, '1' ); ?> />
```

### ⚫ XSS — `includes/class-wp-post-redirect-admin.php:205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-post-redirect-admin.php
+++ b/includes/class-wp-post-redirect-admin.php
@@ -205 +205 @@
+                        // FIX: esc_html( $nofollow )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="checkbox" name="<?php echo esc_attr( WP_Post_Redirect::META_REL_NOFOLLOW ); ?>" value="1" <?php checked( $nofollow, '1' ); ?> />
```

---

```
======================================
Round Summary

Target:          wp-post-redirect
Version:         2.2
Finding:         xss via echo
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      echo '<td style="text-align:center;">' . $blank . '</td>';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
