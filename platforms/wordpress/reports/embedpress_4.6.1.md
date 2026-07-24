# Vulnerability Scan Report — `embedpress` v4.6.1

- Generated: 2026-07-24 14:12:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `879ee4c6b9c2a12e6daaac24d41d7c8e3fc5c64a71034a2281d652fb701c2517`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 6 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `Core/LocalizationManager.php:593` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/Core/LocalizationManager.php
+++ b/Core/LocalizationManager.php
@@ -593 +593 @@
+            // FIX: strip CR/LF and sanitize before header( $cookie )
             header('Set-Cookie: ' . $cookie, false);
```

### 🟢 SSRF — `EmbedPress/Includes/Classes/GoogleReviewsRenderer.php:1934` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $q/$session_token)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Includes/Classes/GoogleReviewsRenderer.php
+++ b/EmbedPress/Includes/Classes/GoogleReviewsRenderer.php
@@ -1934 +1934 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($url, [
```

### 🟢 XSS — `EmbedPress/Shortcode.php:1216` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $html)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Shortcode.php
+++ b/EmbedPress/Shortcode.php
@@ -1216 +1216 @@
+// FIX: esc_html( $dom )   /* or esc_attr / wp_kses_post depending on context */
 echo $dom;
```

### 🟣 BROKEN_ACCESS_CONTROL — `EmbedPress/Includes/Classes/FeatureNoticeManager.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:embedpress_dismiss_feature_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `EmbedPress/Includes/Classes/FeatureNoticeManager.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:embedpress_skip_feature_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_skip_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `EmbedPress/Includes/Classes/FeatureNoticeManager.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:embedpress_view_feature_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_view_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `EmbedPress/Includes/Classes/Helper.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:lock_content_form_handler`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'lock_content_form_handler' -> lock_content_form_handler() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `EmbedPress/Includes/Classes/Helper.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:embedpress_gutenberg_password_check`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'embedpress_gutenberg_password_check' -> gutenberg_password_check() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `EmbedPress/Includes/Classes/Helper.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:loadmore_data_handler`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'loadmore_data_handler' -> loadmore_data_handler() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `EmbedPress/Includes/Classes/GoogleReviewsRestController.php:517` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Includes/Classes/GoogleReviewsRestController.php
+++ b/EmbedPress/Includes/Classes/GoogleReviewsRestController.php
@@ -517 +517 @@
+            // FIX: wp_http_validate_url( $res ) + host allowlist before the request
             $res = wp_remote_get('https://api.apify.com/v2/users/me?token=' . rawurlencode($key), ['timeout' => 12]);
```

### ⚫ SSRF — `EmbedPress/Includes/Classes/GoogleReviewsRenderer.php:1770` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $place_id)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Includes/Classes/GoogleReviewsRenderer.php
+++ b/EmbedPress/Includes/Classes/GoogleReviewsRenderer.php
@@ -1770 +1770 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(self::ENDPOINT_NEW_DETAILS . rawurlencode($place_id), [
```

### ⚫ SSRF — `EmbedPress/Includes/Classes/Helper.php:1112` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $access_token/$user_uri)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Includes/Classes/Helper.php
+++ b/EmbedPress/Includes/Classes/Helper.php
@@ -1112 +1112 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($events_endpoint, $args);
```

### ⚫ SSRF — `EmbedPress/Includes/Classes/Helper.php:1180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $access_token/$user_uri)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Includes/Classes/Helper.php
+++ b/EmbedPress/Includes/Classes/Helper.php
@@ -1180 +1180 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($events_endpoint, $args);
```

### ⚫ PATH_TRAVERSAL — `EmbedPress/Includes/Classes/Pdf_Thumbnail_Handler.php:192` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Includes/Classes/Pdf_Thumbnail_Handler.php
+++ b/EmbedPress/Includes/Classes/Pdf_Thumbnail_Handler.php
@@ -192 +192 @@
+// FIX: sanitize_file_name( basename( $thumb_path ) ) + base-dir containment check
 file_put_contents($thumb_path, $decoded);
```

### ⚫ SSRF — `EmbedPress/Ends/Back/Handler.php:184` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Handler.php
+++ b/EmbedPress/Ends/Back/Handler.php
@@ -184 +184 @@
+                // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                 $response = wp_remote_get('https://graph.instagram.com/v24.0/me?fields=id,username&access_token=' . $access_token);
```

### ⚫ SSRF — `EmbedPress/Ends/Back/Handler.php:186` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Handler.php
+++ b/EmbedPress/Ends/Back/Handler.php
@@ -186 +186 @@
+                // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                 $response = wp_remote_get('https://graph.facebook.com/v19.0/me/accounts?fields=connected_instagram_account{id,name,username,followers_count}&access_token=' . $access_token);
```

### ⚫ SSRF — `EmbedPress/Ends/Back/Handler.php:227` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Handler.php
+++ b/EmbedPress/Ends/Back/Handler.php
@@ -227 +227 @@
+                // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                 $response = wp_remote_get('https://graph.instagram.com/v24.0/me?fields=biography,id,username,website,followers_count,media_count,profile_picture_url,name&access_token=' . $access_token);
```

### ⚫ SSRF — `EmbedPress/Ends/Back/Handler.php:229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Handler.php
+++ b/EmbedPress/Ends/Back/Handler.php
@@ -229 +229 @@
+                // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                 $response = wp_remote_get('https://graph.facebook.com/v19.0/me/accounts?fields=connected_instagram_account{id,name,username,followers_count}&access_token=' . $access_token);
```

---

```
======================================
Round Summary

Target:          embedpress
Version:         4.6.1
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 9
Root Cause:      header('Set-Cookie: ' . $cookie, false);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
