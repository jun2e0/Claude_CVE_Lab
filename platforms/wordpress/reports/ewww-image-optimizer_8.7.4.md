# Vulnerability Scan Report — `ewww-image-optimizer` v8.7.4

- Generated: 2026-07-22 11:51:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d02d8a70e6fe9dd2088aa1465a679f0afea636227c6225bb7782f8f20d2a6fba`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `bulk.php:1501` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/bulk.php
+++ b/bulk.php
@@ -1501 +1501 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $attachments )   /* never interpolate raw */
 $attachments = $wpdb->get_col( "SELECT ID FROM $wpdb->posts WHERE post_type = 'attachment' AND (post_mime_type LIKE '%%image%%' OR post_mime_type LIKE '%%pdf%%') AND ID IN ({$ids}) ORDER BY ID DESC" ); // phpcs:ignore WordPress.DB.PreparedSQL
```

### 🟡 SSRF — `common.php:4761` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/common.php
+++ b/common.php
@@ -4761 +4761 @@
+// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 $result = wp_remote_get(
```

### 🟢 XSS — `common.php:4853` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/common.php
+++ b/common.php
@@ -4853 +4853 @@
+// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 ewwwio_debug_message( print_r( $result, true ) );
```

### 🔵 XSS — `classes/class-ewww-nextcellent.php:122` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print_r, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-ewww-nextcellent.php
+++ b/classes/class-ewww-nextcellent.php
@@ -122 +122 @@
+				// FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
 				ewwwio_debug_message( print_r( $_REQUEST, true ) );
```

## Cross-verified false positives

### ⚫ XSS — `common.php:12461` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/common.php
+++ b/common.php
@@ -12461 +12461 @@
+				// FIX: esc_html( $total_savings )   /* or esc_attr / wp_kses_post depending on context */
 				<div id='ewww-savings-fill' data-score='<?php echo intval( $total_savings / $total_sizes[1] * 100 ); ?>' class='ewww-bar-fill'></div>
```

---

```
======================================
Round Summary

Target:          ewww-image-optimizer
Version:         8.7.4
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      $attachments = $wpdb->get_col( "SELECT ID FROM $wpdb->posts WHERE post_type = 'a
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
