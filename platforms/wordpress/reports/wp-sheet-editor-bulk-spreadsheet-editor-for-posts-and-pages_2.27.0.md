# Vulnerability Scan Report — `wp-sheet-editor-bulk-spreadsheet-editor-for-posts-and-pages` v2.27.0

- Generated: 2026-07-22 07:11:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0dfe81aaae77a44294f5c3a2347448cdcf131dce5d5d5ff4b8311ee0715fbddf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `modules/wp-sheet-editor/inc/ajax.php:355` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/wp-sheet-editor/inc/ajax.php
+++ b/modules/wp-sheet-editor/inc/ajax.php
@@ -355 +355 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $posts_found )   /* never interpolate raw */
 $posts_found = $wpdb->get_results( $sql );
```

### 🟡 LFI — `modules/wp-sheet-editor/views/whats-new.php:27` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/wp-sheet-editor/views/whats-new.php
+++ b/modules/wp-sheet-editor/views/whats-new.php
@@ -27 +27 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 include_once $path;
```

### ⚪ RCE — `modules/wp-sheet-editor/inc/api/helpers.php:2390` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/wp-sheet-editor/inc/api/helpers.php
+++ b/modules/wp-sheet-editor/inc/api/helpers.php
@@ -2390 +2390 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $out ) + allowlist
 				$out = call_user_func( $column_settings['get_value_callback'], $post, $column_key, $column_settings );
```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/wp-sheet-editor/inc/ajax.php:719` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:vgse_dismiss_review_tip`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_review_tip() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/wp-sheet-editor/inc/ajax.php:725` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:vgse_save_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_rows() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `modules/wp-sheet-editor/inc/api/data.php:432` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/wp-sheet-editor/inc/api/data.php
+++ b/modules/wp-sheet-editor/inc/api/data.php
@@ -432 +432 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 			$results = $wpdb->get_results( $wpdb->prepare( "SELECT post_title FROM $wpdb->posts WHERE post_type = %s AND post_status IN ($statuses_in_query_placeholders) ORDER BY post_title ASC", array_merge( array( $post_type ), $statuses ) ), $output );
```

### ⚫ SQLI — `modules/wp-sheet-editor/inc/api/helpers.php:650` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/wp-sheet-editor/inc/api/helpers.php
+++ b/modules/wp-sheet-editor/inc/api/helpers.php
@@ -650 +650 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $out )   /* never interpolate raw */
 			$out = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $wpdb->posts WHERE post_title = %s AND post_type = %s", $title, $post_type ), OBJECT );
```

---

```
======================================
Round Summary

Target:          wp-sheet-editor-bulk-spreadsheet-editor-for-posts-and-pages
Version:         2.27.0
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 2
Root Cause:      $posts_found = $wpdb->get_results( $sql );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
