# Vulnerability Scan Report — `nextend-facebook-connect` v3.1.26

- Generated: 2026-07-29 03:11:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9ebf81cd816c5134477811f8538c2ad35d3747823906bcfc4d4c5db809ec558d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 3 |
| ⚪ needs_review | 8 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `NSL/Persistent/Storage/Session.php:73` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/NSL/Persistent/Storage/Session.php
+++ b/NSL/Persistent/Storage/Session.php
@@ -73 +73 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = maybe_unserialize(get_site_transient($this->sessionId));
```

### 🟡 SSRF — `includes/oauth2.php:138` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/oauth2.php
+++ b/includes/oauth2.php
@@ -138 +138 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post($this->endpointAccessToken, $this->extendAuthenticateHttpArgs($this->extendAllHttpArgs($http_args)));
```

### 🟢 OPEN_REDIRECT — `admin/admin.php:284` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -284 +284 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $providers[$providerID], home_url() ) )
 wp_redirect(NextendSocialLogin::$providers[$providerID]->getAdmin()
```

### 🔵 OPEN_REDIRECT — `admin/admin.php:263` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -263 +263 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $view, home_url() ) )
                 wp_redirect(self::getAdminUrl($view));
```

### 🔵 XSS — `admin/admin.php:841` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -841 +841 @@
+            // FIX: esc_html( $view )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="view" value="<?php echo $view; ?>"/>
```

### 🔵 LFI — `admin/templates/global-settings.php:65` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/templates/global-settings.php
+++ b/admin/templates/global-settings.php
@@ -65 +65 @@
+        // FIX: use an allowlist; validate_file($subview) and restrict to a known base dir
         include(dirname(__FILE__) . '/settings/' . $subview . '.php');
```

### ⚪ LFI — `admin/admin.php:104` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -104 +104 @@
+            // FIX: use an allowlist; validate_file($view) and restrict to a known base dir
             include(dirname(__FILE__) . '/templates/' . $view . '.php');
```

### ⚪ LFI — `admin/admin.php:107` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -107 +107 @@
+            // FIX: use an allowlist; validate_file($view) and restrict to a known base dir
             include(dirname(__FILE__) . '/templates/' . $view . '.php');
```

### ⚪ XSS — `admin/templates/global-settings.php:39` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/templates/global-settings.php
+++ b/admin/templates/global-settings.php
@@ -39 +39 @@
+           // FIX: esc_html( $subview )   /* or esc_attr / wp_kses_post depending on context */
            class="nsl-admin-nav-tab<?php if ($subview === 'comment'): ?> nsl-admin-nav-tab-active<?php endif; ?>"><?php _e('Comment', 'nextend-facebook-connect'); ?><?php echo $proBadge; ?></a>
```

### ⚪ XSS — `admin/templates/global-settings.php:41` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/templates/global-settings.php
+++ b/admin/templates/global-settings.php
@@ -41 +41 @@
+           // FIX: esc_html( $subview )   /* or esc_attr / wp_kses_post depending on context */
            class="nsl-admin-nav-tab<?php if ($subview === 'woocommerce'): ?> nsl-admin-nav-tab-active<?php endif; ?>">WooCommerce<?php echo $proBadge; ?></a>
```

### ⚪ XSS — `admin/templates/global-settings.php:43` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/templates/global-settings.php
+++ b/admin/templates/global-settings.php
@@ -43 +43 @@
+           // FIX: esc_html( $subview )   /* or esc_attr / wp_kses_post depending on context */
            class="nsl-admin-nav-tab<?php if ($subview === 'buddypress'): ?> nsl-admin-nav-tab-active<?php endif; ?>">BuddyPress<?php echo $proBadge; ?></a>
```

### ⚪ XSS — `admin/templates/global-settings.php:45` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/templates/global-settings.php
+++ b/admin/templates/global-settings.php
@@ -45 +45 @@
+           // FIX: esc_html( $subview )   /* or esc_attr / wp_kses_post depending on context */
            class="nsl-admin-nav-tab<?php if ($subview === 'memberpress'): ?> nsl-admin-nav-tab-active<?php endif; ?>">MemberPress<?php echo $proBadge; ?></a>
```

### ⚪ XSS — `admin/templates/global-settings.php:47` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/templates/global-settings.php
+++ b/admin/templates/global-settings.php
@@ -47 +47 @@
+           // FIX: esc_html( $subview )   /* or esc_attr / wp_kses_post depending on context */
            class="nsl-admin-nav-tab<?php if ($subview === 'userpro'): ?> nsl-admin-nav-tab-active<?php endif; ?>">UserPro<?php echo $proBadge; ?></a>
```

### ⚪ XSS — `admin/templates/global-settings.php:55` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/templates/global-settings.php
+++ b/admin/templates/global-settings.php
@@ -55 +55 @@
+           // FIX: esc_html( $subview )   /* or esc_attr / wp_kses_post depending on context */
            class="nsl-admin-nav-tab<?php if ($subview === 'custom-actions'): ?> nsl-admin-nav-tab-active<?php endif; ?>"><?php _e('Custom Actions', 'nextend-facebook-connect'); ?><?php echo $proBadge; ?></a>
```

## Cross-verified false positives

### ⚫ SSRF — `admin/templates/test-connection.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/templates/test-connection.php
+++ b/admin/templates/test-connection.php
@@ -15 +15 @@
+// FIX: wp_http_validate_url( $ch ) + host allowlist before the request
 curl_setopt($ch, CURLOPT_URL, $provider->getTestUrl());
```

### ⚫ OPEN_REDIRECT — `admin/admin.php:144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -144 +144 @@
+                                // FIX: wp_safe_redirect( wp_validate_redirect( $providers[$_GET['provider'], home_url() ) )
                                 wp_redirect(NextendSocialLogin::$providers[$_GET['provider']]->getAdmin()
```

### ⚫ OPEN_REDIRECT — `admin/admin.php:160` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -160 +160 @@
+                                // FIX: wp_safe_redirect( wp_validate_redirect( $providers[$_GET['provider'], home_url() ) )
                                 wp_redirect(NextendSocialLogin::$providers[$_GET['provider']]->getAdmin()
```

### ⚫ OPEN_REDIRECT — `admin/admin.php:252` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -252 +252 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['subview'], home_url() ) )
                 wp_redirect(self::getAdminSettingsUrl(!empty($_REQUEST['subview']) ? $_REQUEST['subview'] : ''));
```

### ⚫ XSS — `admin/templates/global-settings.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/templates/global-settings.php
+++ b/admin/templates/global-settings.php
@@ -62 +62 @@
+        // FIX: esc_html( $subview )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="subview" value="<?php echo esc_attr($subview); ?>"/>
```

---

```
======================================
Round Summary

Target:          nextend-facebook-connect
Version:         3.1.26
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      14  FalsePositives(x-verified): 5
Root Cause:      $data = maybe_unserialize(get_site_transient($this->sessionId));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
