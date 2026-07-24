# Vulnerability Scan Report — `booking-package` v1.7.22

- Generated: 2026-07-24 04:45:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `468734008773da548fcaad2d28314134cdc856478f184e92a1a9c260b997dedb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 46 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟠 OPEN_REDIRECT — `index.php:717` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -717 +717 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
 				header('Location: '.$redirect_to);
```

### 🟠 HEADER_INJECTION — `index.php:717` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -717 +717 @@
+				// FIX: strip CR/LF and sanitize before header( $redirect_to )
 				header('Location: '.$redirect_to);
```

### 🟠 SQLI — `lib/Schedule.php:9189` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->get_row with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -9189 +9189 @@
+    		// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
     		$row = $wpdb->get_row($sql, ARRAY_A);
```

### 🟠 PATH_TRAVERSAL — `lib/Setting.php:5981` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/lib/Setting.php
+++ b/lib/Setting.php
@@ -5981 +5981 @@
+            // FIX: sanitize_file_name( basename( $dirname ) ) + base-dir containment check
             file_put_contents($dirname . '/' . $fileName, $value);
```

### 🟠 PATH_TRAVERSAL — `lib/Setting.php:6066` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/lib/Setting.php
+++ b/lib/Setting.php
@@ -6066 +6066 @@
+            // FIX: sanitize_file_name( basename( $dirname ) ) + base-dir containment check
             file_put_contents($dirname . '/' . $fileName, $value);
```

### 🔵 HEADER_INJECTION — `index.php:5027` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -5027 +5027 @@
+					// FIX: strip CR/LF and sanitize before header( $this )
 					setcookie($this->prefix.'accountKey', $_POST['accountKey'], $expire);
```

### ⚪ XSS — `index.php:992` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -992 +992 @@
+						// FIX: esc_html( $calendarAccount['name'] )   /* or esc_attr / wp_kses_post depending on context */
 						print "<div class='calendarName'>" . $calendarAccount['name'] . "</div>";
```

### ⚪ LFI — `index.php:1647` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -1647 +1647 @@
+					// FIX: use an allowlist; validate_file($page) and restrict to a known base dir
 					$page = get_pages(array('include' => intval($calendarAccount[$value['key']])));
```

### ⚪ LFI — `index.php:1661` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -1661 +1661 @@
+				// FIX: use an allowlist; validate_file($page) and restrict to a known base dir
 				$page = get_pages(array('include' => intval($calendarAccount['redirectPage'])));
```

### ⚪ SQLI — `lib/Schedule.php:748` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -748 +748 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 			$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:1063` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -1063 +1063 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 					$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:1373` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -1373 +1373 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 			$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:1479` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -1479 +1479 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 			$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:1667` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -1667 +1667 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 			$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:2329` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -2329 +2329 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 			$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:3194` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -3194 +3194 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 			$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:3811` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -3811 +3811 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query("UPDATE " . $tmp_table_name . " SET `accountKey` = " . $accountKey . ";");
```

### ⚪ SQLI — `lib/Schedule.php:4374` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -4374 +4374 @@
+        		// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
         		$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:4534` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -4534 +4534 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 			$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:4726` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -4726 +4726 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 					$row = $wpdb->get_row($sql);
```

### ⚪ SQLI — `lib/Schedule.php:4873` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -4873 +4873 @@
+							// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 							$row = $wpdb->get_row($sql);
```

### ⚪ SQLI — `lib/Schedule.php:4892` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -4892 +4892 @@
+							// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 							$row = $wpdb->get_row($sql);
```

### ⚪ SQLI — `lib/Schedule.php:5041` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -5041 +5041 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 					$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:5567` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -5567 +5567 @@
+							// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 							$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:5648` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -5648 +5648 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 			$row = $wpdb->get_row(
```

### ⚪ SQLI — `lib/Schedule.php:5690` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -5690 +5690 @@
+						// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 						$row = $wpdb->get_row(
```

### ⚪ PATH_TRAVERSAL — `lib/Schedule.php:7588` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -7588 +7588 @@
+					// FIX: sanitize_file_name( basename( $fp ) ) + base-dir containment check
 					fwrite($fp, rtrim(fputcsv($fp, $value, ',', "\"", "\\", "")) . "\r\n");
```

### ⚪ SQLI — `lib/Schedule.php:7703` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -7703 +7703 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $schedule )   /* never interpolate raw */
 			$schedule = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:7723` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -7723 +7723 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 			$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:8046` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -8046 +8046 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 			$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:8212` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -8212 +8212 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 					$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:8257` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -8257 +8257 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 					$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:8265` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -8265 +8265 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 					$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:8952` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -8952 +8952 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 				$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:9334` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -9334 +9334 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 					$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:9372` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -9372 +9372 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 					$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:9418` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -9418 +9418 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 				$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:9444` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -9444 +9444 @@
+						// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 						$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:9491` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -9491 +9491 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 					$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:10008` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -10008 +10008 @@
+    		// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
     		$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:10524` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -10524 +10524 @@
+    		// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
     		$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:10552` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -10552 +10552 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $bool )   /* never interpolate raw */
 				$bool = $wpdb->query($updateSql);
```

### ⚪ SQLI — `lib/Schedule.php:10681` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -10681 +10681 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 				$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:11373` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -11373 +11373 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 			$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:11523` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -11523 +11523 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 				$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:11878` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -11878 +11878 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 			$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:12347` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -12347 +12347 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 				$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:12720` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -12720 +12720 @@
+							// FIX: $wpdb->prepare( "... WHERE col = %s", $bool )   /* never interpolate raw */
 							$bool = $wpdb->query($updateSql);
```

### ⚪ SQLI — `lib/Schedule.php:12810` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -12810 +12810 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 			$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:14611` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -14611 +14611 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 			$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:15177` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -15177 +15177 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 			$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚪ SQLI — `lib/Schedule.php:15329` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -15329 +15329 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 				$row = $wpdb->get_row($sql, ARRAY_A);
```

## Cross-verified false positives

### ⚫ SQLI — `lib/Schedule.php:2022` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -2022 +2022 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 				$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚫ SQLI — `lib/Schedule.php:14667` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -14667 +14667 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 				$row = $wpdb->get_row($sql, ARRAY_A);
```

### ⚫ XSS — `ajax.php:183` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax.php
+++ b/ajax.php
@@ -183 +183 @@
+				// FIX: esc_html( $_POST['mode'] )   /* or esc_attr / wp_kses_post depending on context */
 				print json_encode(array('status' => 'error', 'mode' => $_POST['mode'], "message" => __("The nonce has been invalidated. Please reload the page.", 'booking-package'), "received_nonce" => $_POST['booking_package_nonce'], "verify_nonce" => $verify_nonce));
```

### ⚫ HEADER_INJECTION — `index.php:211` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -211 +211 @@
+				// FIX: strip CR/LF and sanitize before header( $this )
 				setcookie($this->prefix.'accountKey', intval($_GET['calendar']), $expire);
```

### ⚫ XSS — `index.php:4458` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -4458 +4458 @@
+					// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 					print json_encode($response);
```

### ⚫ XSS — `index.php:4462` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -4462 +4462 @@
+					// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 					print json_encode($response, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP | JSON_UNESCAPED_UNICODE);
```

### ⚫ SQLI — `lib/Schedule.php:5386` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -5386 +5386 @@
+								// FIX: $wpdb->prepare( "... WHERE col = %s", $template_rows )   /* never interpolate raw */
 								$template_rows = $wpdb->get_results($wpdb->prepare($sql, array(intval($accountKey), intval($week))), ARRAY_A);
```

### ⚫ SQLI — `lib/Schedule.php:5778` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/Schedule.php
+++ b/lib/Schedule.php
@@ -5778 +5778 @@
+							// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 							$row = $wpdb->get_row($wpdb->prepare($sql, array(intval($accountKey), $unixTime)), ARRAY_A);
```

---

```
======================================
Round Summary

Target:          booking-package
Version:         1.7.22
Finding:         open_redirect via header_location
Status:          likely_true_positive
Candidates:      52  FalsePositives(x-verified): 8
Root Cause:      header('Location: '.$redirect_to);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
