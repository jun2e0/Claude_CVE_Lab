# Vulnerability Scan Report — `academy` v3.8.5

- Generated: 2026-07-18 13:53:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e86d6a32b9519dde4cc6248b6a1920d80f2df8b818f5dad9281949db39ea4ed0`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 LFI — `includes/ajax/course.php:500` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/ajax/course.php
+++ b/includes/ajax/course.php
@@ -500 +500 @@
+		// FIX: use an allowlist; validate_file($file_open) and restrict to a known base dir
 		$file_open = fopen( $tmp_name, 'r' );
```

### 🔵 RCE — `includes/classes/abstract-ajax-handler.php:46` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/classes/abstract-ajax-handler.php
+++ b/includes/classes/abstract-ajax-handler.php
@@ -46 +46 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $details['callback'] ) + allowlist
 			call_user_func( $details['callback'], wp_unslash( $_POST ) );
```

### 🔵 RCE — `includes/classes/abstract-post-handler.php:41` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/classes/abstract-post-handler.php
+++ b/includes/classes/abstract-post-handler.php
@@ -41 +41 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $details['callback'] ) + allowlist
 			call_user_func( $details['callback'], wp_unslash( $_POST ) );
```

## Cross-verified false positives

### ⚫ SQLI — `includes/api/course.php:665` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/api/course.php
+++ b/includes/api/course.php
@@ -665 +665 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $is_already_in_list )   /* never interpolate raw */
 		$is_already_in_list = $wpdb->get_row( $wpdb->prepare( "SELECT * from {$wpdb->usermeta} WHERE user_id = %d AND meta_key = 'academy_course_wishlist' AND meta_value = %d;", $user_id, $course_id ) );
```

### ⚫ XSS — `templates/curriculums/quiz/attempts/results.php:156` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/curriculums/quiz/attempts/results.php
+++ b/templates/curriculums/quiz/attempts/results.php
@@ -156 +156 @@
+												// FIX: esc_html( $successful_attempt )   /* or esc_attr / wp_kses_post depending on context */
 												<a href="<?php echo esc_url( add_query_arg( array( 'attempt_id' => $successful_attempt->attempt_id ), isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ); ?>">
```

---

```
======================================
Round Summary

Target:          academy
Version:         3.8.5
Finding:         lfi via fopen
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 2
Root Cause:      $file_open = fopen( $tmp_name, 'r' );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
