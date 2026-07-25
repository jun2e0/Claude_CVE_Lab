# Vulnerability Scan Report — `gridlist-view-for-woocommerce` v3.0.9.1

- Generated: 2026-07-25 16:48:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b72458e46f1fa84f7aa1309bd28dfc0854b90163ee5f5ff30df00b41e3e1c9a1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `includes/functions.php:28` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -28 +28 @@
+		            // FIX: strip CR/LF and sanitize before header( $cookie_lgv )
 		            setcookie( 'br_lgv_stat', $cookie_lgv, 0, '/', $domain );
```

### 🟡 XSS — `berocket/includes/admin_notices.php:1259` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/admin_notices.php
+++ b/berocket/includes/admin_notices.php
@@ -1259 +1259 @@
+// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 echo $out;
```

### 🟡 SSRF — `berocket/includes/updater.php:413` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/updater.php
+++ b/berocket/includes/updater.php
@@ -413 +413 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( BeRocket_update_path . 'v1/account_updater', array(
```

### 🔵 XSS — `berocket/includes/error_notices.php:48` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/error_notices.php
+++ b/berocket/includes/error_notices.php
@@ -48 +48 @@
+            // FIX: esc_html( $plugin_id )   /* or esc_attr / wp_kses_post depending on context */
             echo self::get_plugin_error_html($plugin_id);
```

### ⚪ XSS — `berocket/includes/admin/import_export.php:226` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/admin/import_export.php
+++ b/berocket/includes/admin/import_export.php
@@ -226 +226 @@
+            // FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
             <input name="nonce" type="hidden" value="<?php echo $nonce; ?>">
```

### ⚪ XSS — `berocket/includes/admin/import_export.php:267` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/admin/import_export.php
+++ b/berocket/includes/admin/import_export.php
@@ -267 +267 @@
+                // FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="nonce" type="hidden" value="<?php echo $nonce; ?>">
```

### ⚪ XSS — `berocket/includes/admin_notices.php:1348` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/admin_notices.php
+++ b/berocket/includes/admin_notices.php
@@ -1348 +1348 @@
+                    // FIX: esc_html( $plugin['id'] )   /* or esc_attr / wp_kses_post depending on context */
                     <div class="notice notice-info berocket-rate-stars berocket-rate-stars-block berocket-rate-stars-<?php echo $plugin['id']; ?>">
```

### ⚪ XSS — `berocket/includes/custom_post.php:263` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/custom_post.php
+++ b/berocket/includes/custom_post.php
@@ -263 +263 @@
+                            // FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
                             echo '<option value="'.$post_id.'">(ID: '.$post_id.') '.get_the_title($post_id).'</option>';
```

## Cross-verified false positives

### ⚫ SSRF — `berocket/includes/admin_notices.php:1246` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/admin_notices.php
+++ b/berocket/includes/admin_notices.php
@@ -1246 +1246 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post('https://berocket.com/main/subscribe', array(
```

### ⚫ SSRF — `berocket/includes/admin_notices.php:1487` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/admin_notices.php
+++ b/berocket/includes/admin_notices.php
@@ -1487 +1487 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://berocket.com/api/data/add_feature_request', array(
```

---

```
======================================
Round Summary

Target:          gridlist-view-for-woocommerce
Version:         3.0.9.1
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 2
Root Cause:      setcookie( 'br_lgv_stat', $cookie_lgv, 0, '/', $domain );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
