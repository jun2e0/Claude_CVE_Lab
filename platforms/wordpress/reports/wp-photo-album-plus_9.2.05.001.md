# Vulnerability Scan Report — `wp-photo-album-plus` v9.2.05.001

- Generated: 2026-07-22 08:12:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4b3813d956ccb484e64b06f4b92e1ad8829725ce34890dcecf46af1f01c9fffe`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `wppa-wrappers.php:182` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $from)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/wppa-wrappers.php
+++ b/wppa-wrappers.php
@@ -182 +182 @@
+// FIX: sanitize_file_name( basename( $bret ) ) + base-dir containment check
 $bret = $wp_filesystem->copy( $from, $to, $overwrite );
```

### 🔵 SQLI — `wppa-import.php:205` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wppa-import.php
+++ b/wppa-import.php
@@ -205 +205 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $rm_albumcount )   /* never interpolate raw */
 				$rm_albumcount 	= $wpdb->get_var( "SELECT COUNT(*) FROM $wpdb->wppa_realmedialibrary" );//wppa_get_albumcount( $files );
```

## Cross-verified false positives

### ⚫ SQLI — `wppa-ajax.php:919` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wppa-ajax.php
+++ b/wppa-ajax.php
@@ -919 +919 @@
+							// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 							$data = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $wpdb->wppa_photos WHERE id = %d", $photo ), ARRAY_A );
```

### ⚫ SQLI — `wppa-ajax.php:986` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wppa-ajax.php
+++ b/wppa-ajax.php
@@ -986 +986 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 				$data = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $wpdb->wppa_photos WHERE id = %d", $photo ), ARRAY_A );
```

### ⚫ XSS — `wppa-ajax.php:4651` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wppa-ajax.php
+++ b/wppa-ajax.php
@@ -4651 +4651 @@
+	// FIX: esc_html( $err )   /* or esc_attr / wp_kses_post depending on context */
 	echo esc_html( '||' . $err . '||' ) . wp_json_encode( $data );
```

### ⚫ XSS — `wppa-listtable.php:194` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wppa-listtable.php
+++ b/wppa-listtable.php
@@ -194 +194 @@
+			// FIX: esc_html( $_REQUEST['dir'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="dir" value="' . esc_attr( $_REQUEST['dir'] ) . '" />';
```

### ⚫ XSS — `wppa-listtable.php:197` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wppa-listtable.php
+++ b/wppa-listtable.php
@@ -197 +197 @@
+			// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';
```

### ⚫ XSS — `wppa-listtable.php:200` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wppa-listtable.php
+++ b/wppa-listtable.php
@@ -200 +200 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';
```

---

```
======================================
Round Summary

Target:          wp-photo-album-plus
Version:         9.2.05.001
Finding:         path_traversal via copy
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 6
Root Cause:      $bret = $wp_filesystem->copy( $from, $to, $overwrite );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
