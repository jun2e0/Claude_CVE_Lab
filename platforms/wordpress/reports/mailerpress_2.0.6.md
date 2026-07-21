# Vulnerability Scan Report — `mailerpress` v2.0.6

- Generated: 2026-07-17 13:57:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8b7d64f8c367c5a1582e66f3f2865aa02b0b036cb25765850df81a97230ec30a`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 6 |
| ⚫ likely_false_positive | 15 |

## Findings (candidates / confirmed)

### ⚪ SSRF — `src/Api/Media.php:83` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Api/Media.php
+++ b/src/Api/Media.php
@@ -83 +83 @@
+            // FIX: wp_http_validate_url( $headers ) + host allowlist before the request
             $headers = wp_remote_head($input);
```

### ⚪ LFI — `src/Api/Search.php:69` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Api/Search.php
+++ b/src/Api/Search.php
@@ -69 +69 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         $include = $request->get_param('include');
```

### ⚪ LFI — `src/Api/Search.php:82` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Api/Search.php
+++ b/src/Api/Search.php
@@ -82 +82 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         if (!empty($include)) {
```

### ⚪ LFI — `src/Api/Search.php:83` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Api/Search.php
+++ b/src/Api/Search.php
@@ -83 +83 @@
+            // FIX: use an allowlist; validate_file($ids) and restrict to a known base dir
             $ids = is_array($include) ? $include : explode(',', (string) $include);
```

### ⚪ SQLI — `src/Api/Templates.php:493` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Api/Templates.php
+++ b/src/Api/Templates.php
@@ -493 +493 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $category )   /* never interpolate raw */
         $category = $wpdb->get_row(
```

### ⚪ SQLI — `src/Api/Templates.php:562` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Api/Templates.php
+++ b/src/Api/Templates.php
@@ -562 +562 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $category )   /* never interpolate raw */
         $category = $wpdb->get_row(
```

## Cross-verified false positives

### ⚫ HEADER_INJECTION — `src/Actions/CorsMiddleware.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Actions/CorsMiddleware.php
+++ b/src/Actions/CorsMiddleware.php
@@ -84 +84 @@
+            // FIX: strip CR/LF and sanitize before header( $origin )
             header('Access-Control-Allow-Origin: ' . esc_url_raw($origin));
```

### ⚫ HEADER_INJECTION — `src/Actions/CorsMiddleware.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Actions/CorsMiddleware.php
+++ b/src/Actions/CorsMiddleware.php
@@ -113 +113 @@
+            // FIX: strip CR/LF and sanitize before header( $origin )
             header('Access-Control-Allow-Origin: ' . esc_url_raw($origin));
```

### ⚫ SQLI — `src/Api/Campaigns.php:114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Api/Campaigns.php
+++ b/src/Api/Campaigns.php
@@ -114 +114 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $total_opens )   /* never interpolate raw */
         $total_opens = (int)$wpdb->get_var($wpdb->prepare($total_opens_query, $batch_id));
```

### ⚫ SQLI — `src/Api/Campaigns.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Api/Campaigns.php
+++ b/src/Api/Campaigns.php
@@ -143 +143 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $total_rows )   /* never interpolate raw */
         $total_rows = (int)$wpdb->get_var($wpdb->prepare($count_sql, ...$query_params));
```

### ⚫ SQLI — `src/Api/Campaigns.php:166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Api/Campaigns.php
+++ b/src/Api/Campaigns.php
@@ -166 +166 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
         $results = $wpdb->get_results($wpdb->prepare($query_sql, ...$query_params), ARRAY_A);
```

### ⚫ SQLI — `src/Api/Campaigns.php:294` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Api/Campaigns.php
+++ b/src/Api/Campaigns.php
@@ -294 +294 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
         $results = $wpdb->get_results($wpdb->prepare($query_sql, ...$query_params), ARRAY_A);
```

### ⚫ SQLI — `src/Api/Campaigns.php:349` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Api/Campaigns.php
+++ b/src/Api/Campaigns.php
@@ -349 +349 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $total_rows )   /* never interpolate raw */
         $total_rows = (int)$wpdb->get_var($wpdb->prepare($count_sql, ...$query_params));
```

### ⚫ SQLI — `src/Api/Campaigns.php:373` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Api/Campaigns.php
+++ b/src/Api/Campaigns.php
@@ -373 +373 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
         $results = $wpdb->get_results($wpdb->prepare($query_sql, ...$query_params), ARRAY_A);
```

### ⚫ SQLI — `src/Api/Campaigns.php:1125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Api/Campaigns.php
+++ b/src/Api/Campaigns.php
@@ -1125 +1125 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
         $results = $wpdb->get_results($wpdb->prepare($query, ...$query_params));
```

### ⚫ SQLI — `src/Api/Campaigns.php:1398` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Api/Campaigns.php
+++ b/src/Api/Campaigns.php
@@ -1398 +1398 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $total_rows )   /* never interpolate raw */
         $total_rows = $wpdb->get_var($wpdb->prepare($countQuery, ...$query_params));
```

### ⚫ SQLI — `src/Api/Contacts.php:1748` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Api/Contacts.php
+++ b/src/Api/Contacts.php
@@ -1748 +1748 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $deleted )   /* never interpolate raw */
         $deleted = $wpdb->query($wpdb->prepare("DELETE FROM {$table_name} WHERE contact_id IN ({$placeholders})", ...$contact_ids));
```

### ⚫ SQLI — `src/Api/Contacts.php:1964` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Api/Contacts.php
+++ b/src/Api/Contacts.php
@@ -1964 +1964 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $contact_ids )   /* never interpolate raw */
             $contact_ids = $wpdb->get_col($wpdb->prepare(
```

### ⚫ HEADER_INJECTION — `src/Middleware/CorsMiddleware.php:57` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Middleware/CorsMiddleware.php
+++ b/src/Middleware/CorsMiddleware.php
@@ -57 +57 @@
+            // FIX: strip CR/LF and sanitize before header( $origin )
             header('Access-Control-Allow-Origin: ' . esc_url_raw($origin));
```

### ⚫ HEADER_INJECTION — `src/Middleware/CorsMiddleware.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Middleware/CorsMiddleware.php
+++ b/src/Middleware/CorsMiddleware.php
@@ -86 +86 @@
+            // FIX: strip CR/LF and sanitize before header( $origin )
             header('Access-Control-Allow-Origin: ' . esc_url_raw($origin));
```

### ⚫ XSS — `templates/manage-subscription.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/manage-subscription.php
+++ b/templates/manage-subscription.php
@@ -107 +107 @@
+            // FIX: esc_html( $accessToken )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="mailerpress_cid" value="<?php echo esc_attr($accessToken ?? ''); ?>">
```

---

```
======================================
Round Summary

Target:          mailerpress
Version:         2.0.6
Finding:         ssrf via wp_remote
Status:          needs_review
Candidates:      6  FalsePositives(x-verified): 15
Root Cause:      $headers = wp_remote_head($input);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
