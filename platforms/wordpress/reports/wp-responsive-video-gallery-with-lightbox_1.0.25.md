# Vulnerability Scan Report — `wp-responsive-video-gallery-with-lightbox` v1.0.25

- Generated: 2026-07-27 07:10:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b5fe05c7d32e7c7cc4199285dab7f73638cb7fe4116dac2977d1ec1a5310ede1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `wp-responsive-video-gallery-with-lightbox.php:253` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-video-gallery-with-lightbox.php
+++ b/wp-responsive-video-gallery-with-lightbox.php
@@ -253 +253 @@
+// FIX: use an allowlist; validate_file($videoInfo) and restrict to a known base dir
 $videoInfo=  file_get_contents("https://www.youtube.com/watch?v=$vid");
```

### 🟡 SQLI — `wp-responsive-video-gallery-with-lightbox.php:1195` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-video-gallery-with-lightbox.php
+++ b/wp-responsive-video-gallery-with-lightbox.php
@@ -1195 +1195 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $rows )   /* never interpolate raw */
 $rows = $wpdb->get_results ( $query ,'ARRAY_A' );
```

### 🟡 SQLI — `wp-responsive-video-gallery-with-lightbox.php:1477` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-video-gallery-with-lightbox.php
+++ b/wp-responsive-video-gallery-with-lightbox.php
@@ -1477 +1477 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query ( $query );
```

### 🟡 SQLI — `wp-responsive-video-gallery-with-lightbox.php:1555` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-video-gallery-with-lightbox.php
+++ b/wp-responsive-video-gallery-with-lightbox.php
@@ -1555 +1555 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query ( $query );
```

### 🔵 SSRF — `wp-responsive-video-gallery-with-lightbox.php:306` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-video-gallery-with-lightbox.php
+++ b/wp-responsive-video-gallery-with-lightbox.php
@@ -306 +306 @@
+                 // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                  $response = wp_remote_get(sanitize_text_field($_POST['url']));
```

## Cross-verified false positives

### ⚫ XSS — `wp-responsive-video-gallery-with-lightbox.php:2065` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-video-gallery-with-lightbox.php
+++ b/wp-responsive-video-gallery-with-lightbox.php
@@ -2065 +2065 @@
+										 // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 										 <input type="hidden" name="videoid" id="videoid" value="<?php echo (int) htmlentities(strip_tags($_GET['id']),ENT_QUOTES); ?>">
```

---

```
======================================
Round Summary

Target:          wp-responsive-video-gallery-with-lightbox
Version:         1.0.25
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      $videoInfo=  file_get_contents("https://www.youtube.com/watch?v=$vid");
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
