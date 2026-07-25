# Vulnerability Scan Report — `dsidxpress` v3.19.1

- Generated: 2026-07-25 02:23:41Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `7562f37aabacf7deb0342bf5dcc6fbeaf1c0e967cc457278a96d8c2befc722d3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟢 likely_true_positive_dataflow | 8 |
| ⚪ needs_review | 26 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `ajax-handler.php:573` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -573 +573 @@
+		// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo $apiHttpResponse["body"];
```

### 🟠 XSS — `ajax-handler.php:592` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -592 +592 @@
+		// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo $apiHttpResponse["body"];
```

### 🟠 XSS — `ajax-handler.php:620` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -620 +620 @@
+		// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo $apiHttpResponse["body"];
```

### 🟠 XSS — `ajax-handler.php:627` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -627 +627 @@
+		// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo $apiHttpResponse["body"];
```

### 🟠 XSS — `ajax-handler.php:666` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -666 +666 @@
+		// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo $apiHttpResponse["body"];
```

### 🟢 HEADER_INJECTION — `ajax-handler.php:458` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -458 +458 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 setcookie('dsidx-visitor-public-id', $response->Visitor->PublicID, $remember, '/');
```

### 🟢 HEADER_INJECTION — `api-request.php:118` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $params)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/api-request.php
+++ b/api-request.php
@@ -118 +118 @@
+// FIX: strip CR/LF and sanitize before header( $requestUri )
 header('Location: ' . $requestUri . '?' . http_build_query($params));
```

### 🟢 OPEN_REDIRECT — `idx-listings-pages.php:64` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/idx-listings-pages.php
+++ b/idx-listings-pages.php
@@ -64 +64 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect, home_url() ) )
 header("Location: $redirect", true, 301);
```

### 🟢 HEADER_INJECTION — `idx-listings-pages.php:64` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/idx-listings-pages.php
+++ b/idx-listings-pages.php
@@ -64 +64 @@
+// FIX: strip CR/LF and sanitize before header( $redirect )
 header("Location: $redirect", true, 301);
```

### 🟢 OPEN_REDIRECT — `rewrite.php:73` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/rewrite.php
+++ b/rewrite.php
@@ -73 +73 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 wp_redirect( $url, 301 );
```

### 🟢 XSS — `widget-idx-guided-search.php:113` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/widget-idx-guided-search.php
+++ b/widget-idx-guided-search.php
@@ -113 +113 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 echo "<option value=\"{$id}\"{$selected}>{$name}</option>";
```

### 🟢 XSS — `widget-idx-guided-search.php:245` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/widget-idx-guided-search.php
+++ b/widget-idx-guided-search.php
@@ -245 +245 @@
+// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="'.$i.'"'.$selected.'>'.$i.'+</option>';
```

### 🟢 XSS — `widget-idx-guided-search.php:258` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/widget-idx-guided-search.php
+++ b/widget-idx-guided-search.php
@@ -258 +258 @@
+// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="'.$i.'"'.$selected.'>'.$i.'+</option>';
```

### ⚪ XSS — `ajax-handler.php:141` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -141 +141 @@
+		// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:166` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -166 +166 @@
+		// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:188` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -188 +188 @@
+		// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:292` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -292 +292 @@
+			// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 			echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:324` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -324 +324 @@
+		// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo($apiHttpResponse["body"]);
```

### ⚪ XSS — `ajax-handler.php:329` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -329 +329 @@
+		// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:375` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -375 +375 @@
+		// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:399` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -399 +399 @@
+		// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:404` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -404 +404 @@
+		// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:415` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -415 +415 @@
+				// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 				echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:435` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -435 +435 @@
+		// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:517` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -517 +517 @@
+		// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:539` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -539 +539 @@
+		// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:544` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -544 +544 @@
+		// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:567` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -567 +567 @@
+		// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 		echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:585` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -585 +585 @@
+				// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 				echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:612` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -612 +612 @@
+					// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 					echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:658` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -658 +658 @@
+				// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 				echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:714` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -714 +714 @@
+			// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 			echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:740` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -740 +740 @@
+				// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 				echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:757` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -757 +757 @@
+				// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 				echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:780` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -780 +780 @@
+				// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 				echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:802` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -802 +802 @@
+				// FIX: esc_html( $apiHttpResponse["body"] )   /* or esc_attr / wp_kses_post depending on context */
 				echo $apiHttpResponse["body"];
```

### ⚪ XSS — `ajax-handler.php:814` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -814 +814 @@
+				// FIX: esc_html( $apiHttpResponse['body'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo $apiHttpResponse['body'];
```

### ⚪ XSS — `ajax-handler.php:826` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -826 +826 @@
+				// FIX: esc_html( $apiHttpResponse['body'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo $apiHttpResponse['body'];
```

### ⚪ XSS — `ajax-handler.php:865` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -865 +865 @@
+		// FIX: esc_html( $apiHttpResponse['body'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo $apiHttpResponse['body'];
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `api-request.php:118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [interprocedural (param $params)]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/api-request.php
+++ b/api-request.php
@@ -118 +118 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $requestUri, home_url() ) )
 header('Location: ' . $requestUri . '?' . http_build_query($params));
```

---

```
======================================
Round Summary

Target:          dsidxpress
Version:         3.19.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      39  FalsePositives(x-verified): 1
Root Cause:      echo $apiHttpResponse["body"];
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
