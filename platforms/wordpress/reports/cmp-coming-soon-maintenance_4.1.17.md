# Vulnerability Scan Report — `cmp-coming-soon-maintenance` v4.1.17

- Generated: 2026-07-29 12:03:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5f4c38b55bc8dd3a692e21ab98d26e8f268253ef54895db4292dfd4515f17bcd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/render/graphic-slider.php:5` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/inc/render/graphic-slider.php
+++ b/inc/render/graphic-slider.php
@@ -5 +5 @@
+    // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
     echo $this->cmp_background( $_GET['background'], $themeslug );
```

### 🟠 LFI — `niteo-cmp.php:830` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/niteo-cmp.php
+++ b/niteo-cmp.php
@@ -830 +830 @@
+					// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 					require_once($this->cmp_theme_dir($theme) . $theme . '/' . $theme . '-theme.php');
```

### 🟠 LFI — `niteo-cmp.php:960` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/niteo-cmp.php
+++ b/niteo-cmp.php
@@ -960 +960 @@
+				// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 				require_once($this->cmp_theme_dir($theme) . $theme . '/' . $theme . '-theme.php');
```

### 🟡 XSS — `niteo-cmp.php:1311` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/niteo-cmp.php
+++ b/niteo-cmp.php
@@ -1311 +1311 @@
+// FIX: esc_html( $transient )   /* or esc_attr / wp_kses_post depending on context */
 echo $transient;
```

### 🟡 XSS — `niteo-cmp.php:1328` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/niteo-cmp.php
+++ b/niteo-cmp.php
@@ -1328 +1328 @@
+// FIX: esc_html( $updatecheck_transient )   /* or esc_attr / wp_kses_post depending on context */
 echo $updatecheck_transient;
```

### 🟢 XSS — `niteo-cmp.php:1521` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/niteo-cmp.php
+++ b/niteo-cmp.php
@@ -1521 +1521 @@
+// FIX: esc_html( $unzipfile )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="notice notice-error is-dismissible"><p>' . __('There was an error unzipping the file due to error: ', 'cmp-coming-soon-maintenance') . $unzipfile->get_error_message() . '</p></div>';
```

### 🔵 XSS — `niteo-cmp.php:1517` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/niteo-cmp.php
+++ b/niteo-cmp.php
@@ -1517 +1517 @@
+								// FIX: esc_html( $file['name'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<div class="notice notice-success is-dismissible"><p>CMP ' . ucwords(str_replace('_', ' ', $file['name'])) . ' ' . __('Theme has been updated to latest version!', 'cmp-coming-soon-maintenance') . '</p></div>';
```

### 🔵 XSS — `niteo-cmp.php:1536` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/niteo-cmp.php
+++ b/niteo-cmp.php
@@ -1536 +1536 @@
+					// FIX: esc_html( $file['tmp_name'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<div class="notice notice-error is-dismissible"><p>' . __('Error during updating Theme files:', 'cmp-coming-soon-maintenance') . ' ' . $file['tmp_name']->get_error_message() . '</p></div>';
```

### 🔵 PATH_TRAVERSAL — `niteo-cmp.php:3081` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/niteo-cmp.php
+++ b/niteo-cmp.php
@@ -3081 +3081 @@
+				// FIX: sanitize_file_name( basename( $fp ) ) + base-dir containment check
 				fwrite($fp, $settings);
```

### 🟣 BROKEN_ACCESS_CONTROL — `niteo-cmp.php:107` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:niteo_subscribe`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler niteo_subscribe() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['cmp-subscribe-action'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `niteo-cmp.php:113` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:cmp_disable_comingsoon_ajax`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler cmp_disable_comingsoon_ajax() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['cmp-coming-soon-maintenance-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `niteo-cmp.php:101` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cmp_ajax_dismiss_activation_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax cmp_ajax_dismiss_activation_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `niteo-cmp.php:108` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:niteo_subscribe`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax niteo_subscribe() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `niteo-cmp.php:1275` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/niteo-cmp.php
+++ b/niteo-cmp.php
@@ -1275 +1275 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post(CMP_UPDATE_URL . '?action=get_metadata&slug=' . $theme_slug, array('body' => array('action' => 'version')));
```

### ⚫ SSRF — `niteo-cmp.php:1837` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/niteo-cmp.php
+++ b/niteo-cmp.php
@@ -1837 +1837 @@
+// FIX: wp_http_validate_url( $mailchimp ) + host allowlist before the request
 $mailchimp = wp_remote_post('https://' . substr($api_key, strpos($api_key, '-') + 1) . '.api.mailchimp.com/3.0/lists/' . $list_id . '/members/' . md5(strtolower($email)), $args);
```

### ⚫ SSRF — `niteo-cmp.php:2579` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/niteo-cmp.php
+++ b/niteo-cmp.php
@@ -2579 +2579 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get('https://' . $dc . '.api.mailchimp.com/3.0/lists/', $args);
```

### ⚫ FILE_UPLOAD — `niteo-cmp.php:1465` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `download_url`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches download_url, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/niteo-cmp.php
+++ b/niteo-cmp.php
@@ -1465 +1465 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$file['tmp_name'] = download_url($file['url']);
```

### ⚫ XSS — `cmp-advanced.php:757` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cmp-advanced.php
+++ b/cmp-advanced.php
@@ -757 +757 @@
+													// FIX: esc_html( $head_scripts )   /* or esc_attr / wp_kses_post depending on context */
 													<input type="text" name="niteoCS_head_scripts[]" value="<?php echo (empty($head_scripts)) ? '' : esc_attr($head_scripts[0]); ?>" placeholder="Insert script full URL" class="regular-text code"><a href="#cmp-misc" class="delete-head_scripts"><i class="far fa-trash-alt"></i></a>
```

### ⚫ XSS — `cmp-advanced.php:789` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cmp-advanced.php
+++ b/cmp-advanced.php
@@ -789 +789 @@
+													// FIX: esc_html( $footer_scripts )   /* or esc_attr / wp_kses_post depending on context */
 													<input type="text" name="niteoCS_footer_scripts[]" value="<?php echo (empty($footer_scripts)) ? '' : esc_attr($footer_scripts[0]); ?>" placeholder="Insert script full URL" class="regular-text code"><a href="#cmp-misc" class="delete-footer_scripts"><i class="far fa-trash-alt"></i></a>
```

---

```
======================================
Round Summary

Target:          cmp-coming-soon-maintenance
Version:         4.1.17
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      13  FalsePositives(x-verified): 6
Root Cause:      echo $this->cmp_background( $_GET['background'], $themeslug );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
