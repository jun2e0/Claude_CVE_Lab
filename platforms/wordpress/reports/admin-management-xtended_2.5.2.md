# Vulnerability Scan Report — `admin-management-xtended` v2.5.2

- Generated: 2026-07-28 05:42:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `306ab5a71fa596fd5909f86aa7d45d551427c51653c0eed320ba9ae157f7952a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ SQLI — `general-functions.php:538` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/general-functions.php
+++ b/general-functions.php
@@ -538 +538 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 	$wpdb->query( $wpdb->prepare( "UPDATE $wpdb->posts SET post_date = %s WHERE ID = %d", $newpostdate, $postid ) );
```

### ⚫ XSS — `general-functions.php:544` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/general-functions.php
+++ b/general-functions.php
@@ -544 +544 @@
+		// FIX: esc_html( $postid )   /* or esc_attr / wp_kses_post depending on context */
 		die( "jQuery('#post-" . esc_attr(intval($postid)) . " abbr').html('" . date( __( 'Y/m/d' ), strtotime( $newpostdate ) ) . "'); jQuery('#post-" . esc_attr(intval($postid)) . "').removeClass('status-publish').addClass('status-future'); jQuery('#post-" . esc_attr(intval($postid)) . " td, #post-" . esc_attr(intval($postid)) . " th').animate( { opacity: 0 }, 300).animate( { opacity: 1 }, 300).animate( { opacity: 0 }, 300).animate( { opacity: 1 }, 300);" );
```

### ⚫ XSS — `general-functions.php:552` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/general-functions.php
+++ b/general-functions.php
@@ -552 +552 @@
+		// FIX: esc_html( $postid )   /* or esc_attr / wp_kses_post depending on context */
 		die( "jQuery('#post-" . esc_attr(intval($postid)) . " abbr').html('" . date( __( 'Y/m/d' ), strtotime( $newpostdate ) ) . "'); jQuery('#post-" . esc_attr(intval($postid)) . "').removeClass('status-future').addClass('status-publish'); jQuery('#post-" . esc_attr(intval($postid)) . " td, #post-" . esc_attr(intval($postid)) . " th').animate( { opacity: 0 }, 300).animate( { opacity: 1 }, 300).animate( { opacity: 0 }, 300).animate( { opacity: 1 }, 300);" );
```

---

```
======================================
Round Summary

Target:          admin-management-xtended
Version:         2.5.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
