# Vulnerability Scan Report — `simple-download-monitor` v4.0.8

- Generated: 2026-07-26 08:32:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `49c0046e4c13e9bf1f94b2fe160b88388d6abb4af1ab2c22f01a4eec418e2e93`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 5 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `includes/sdm-logs-list-table.php:258` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/sdm-logs-list-table.php
+++ b/includes/sdm-logs-list-table.php
@@ -258 +258 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $data_results )   /* never interpolate raw */
 $data_results = $wpdb->get_results( $query );
```

### 🟡 SQLI — `includes/sdm-search-shortcode-handler.php:44` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/sdm-search-shortcode-handler.php
+++ b/includes/sdm-search-shortcode-handler.php
@@ -44 +44 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $query_result )   /* never interpolate raw */
 $query_result = $wpdb->get_results( $querystr, OBJECT );
```

### 🟢 HEADER_INJECTION — `includes/sdm-download-request-handler.php:253` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $filename)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/sdm-download-request-handler.php
+++ b/includes/sdm-download-request-handler.php
@@ -253 +253 @@
+// FIX: strip CR/LF and sanitize before header( $filename )
 header( 'Content-Disposition: attachment; filename="' . basename( $filename ) . '"' );
```

### 🟢 HEADER_INJECTION — `includes/sdm-download-request-handler.php:257` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $filename)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/sdm-download-request-handler.php
+++ b/includes/sdm-download-request-handler.php
@@ -257 +257 @@
+// FIX: strip CR/LF and sanitize before header( $filename )
 header( 'Content-Length: ' . filesize( $filename ) );
```

### 🟢 LFI — `includes/sdm-download-request-handler.php:260` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $filename)]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/includes/sdm-download-request-handler.php
+++ b/includes/sdm-download-request-handler.php
@@ -260 +260 @@
+// FIX: use an allowlist; validate_file($filename) and restrict to a known base dir
 readfile( $filename );
```

### 🟢 OPEN_REDIRECT — `includes/sdm-utility-functions.php:476` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [interprocedural (param $url)]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/includes/sdm-utility-functions.php
+++ b/includes/sdm-utility-functions.php
@@ -476 +476 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 header( 'Location: ' . $url );
```

### 🟢 HEADER_INJECTION — `includes/sdm-utility-functions.php:476` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $url)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/sdm-utility-functions.php
+++ b/includes/sdm-utility-functions.php
@@ -476 +476 @@
+// FIX: strip CR/LF and sanitize before header( $url )
 header( 'Location: ' . $url );
```

### 🟣 BROKEN_ACCESS_CONTROL — `main.php:979` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sdm_tiny_get_post_ids`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. unauth-ajax handler sdm_tiny_get_post_ids_ajax_call() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main.php:1007` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sdm_pop_cats`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler sdm_pop_cats_ajax_call() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/sdm-admin-menu-handler.php:531` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sdm-admin-menu-handler.php
+++ b/includes/sdm-admin-menu-handler.php
@@ -531 +531 @@
+		// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ); ?>" />
```

### ⚫ XSS — `includes/sdm-logs-list-table.php:297` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sdm-logs-list-table.php
+++ b/includes/sdm-logs-list-table.php
@@ -297 +297 @@
+				// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `includes/sdm-logs-list-table.php:300` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sdm-logs-list-table.php
+++ b/includes/sdm-logs-list-table.php
@@ -300 +300 @@
+				// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

---

```
======================================
Round Summary

Target:          simple-download-monitor
Version:         4.0.8
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      9  FalsePositives(x-verified): 3
Root Cause:      $data_results = $wpdb->get_results( $query );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
