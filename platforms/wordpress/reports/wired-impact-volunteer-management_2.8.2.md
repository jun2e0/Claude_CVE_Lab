# Vulnerability Scan Report — `wired-impact-volunteer-management` v2.8.2

- Generated: 2026-07-25 16:49:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9cf48e3d34e0486d9793f4d474be3d7050c5f56faf69f9c52d92d33c4136ce2f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `admin/class-admin.php:427` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-admin.php
+++ b/admin/class-admin.php
@@ -427 +427 @@
+		// FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" id="_volunteer_opp_details_nonce" name="_volunteer_opp_details_nonce" value="<?php echo $nonce; ?>" />
```

### ⚪ XSS — `admin/class-admin.php:1273` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-admin.php
+++ b/admin/class-admin.php
@@ -1273 +1273 @@
+			// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div id="' . $id . '" class="' . $classes . ' "><p>' .  $message . '</p></div>';
```

## Cross-verified false positives

### ⚫ XSS — `admin/pages/volunteers.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/volunteers.php
+++ b/admin/pages/volunteers.php
@@ -43 +43 @@
+	// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="page" value="<?php echo ( isset( $_REQUEST['page'] ) ) ? esc_attr( $_REQUEST['page'] ) : ''; ?>" />
```

---

```
======================================
Round Summary

Target:          wired-impact-volunteer-management
Version:         2.8.2
Finding:         xss via echo
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      <input type="hidden" id="_volunteer_opp_details_nonce" name="_volunteer_opp_deta
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
