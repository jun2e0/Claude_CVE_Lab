# Vulnerability Scan Report — `jeg-elementor-kit` v3.2.10

- Generated: 2026-07-31 00:53:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c055c5b184e00b7b59597b36f5a96aabc3e0e403f22366e17c52e86ffdb57a45`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 7 |
| ⚫ likely_false_positive | 5 |

> Knowledge base has 9 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 CONTENT_DELETE — `class/admin/class-api.php:1093` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_delete_post with no sanitizer/guard on the path. Dataflow: CONTENT_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_post

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -1093 +1093 @@
+		// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 		$sucess = wp_delete_post( $post_id, true );
```

### 🟠 OPTIONS_WRITE — `class/admin/class-api.php:1246` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $options/$version)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -1246 +1246 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		$updated  = update_option( $name, $option, $autoload );
```

### 🟡 SSRF — `class/elements/views/class-mailchimp-view.php:343` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class/elements/views/class-mailchimp-view.php
+++ b/class/elements/views/class-mailchimp-view.php
@@ -343 +343 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟢 OPTIONS_WRITE — `class/admin/class-api.php:1818` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -1818 +1818 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $option_name, $import_data );
```

### 🟢 OPTIONS_WRITE — `class/options/class-settings.php:223` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $settings)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/class/options/class-settings.php
+++ b/class/options/class-settings.php
@@ -223 +223 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $new_settings = Options::update_option( $settings );
```

### 🔵 SSRF — `class/admin/class-api.php:2894` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -2894 +2894 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_get( $data->paths->{$template_name} . '/' . $template_file );
```

### ⚪ OPTIONS_WRITE — `class/admin/class-api.php:2023` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -2023 +2023 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'elementor_active_kit', $post_id );
```

### ⚪ OPTIONS_WRITE — `class/admin/class-api.php:2037` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -2037 +2037 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'jkit_notfound_template', $post_id );
```

### ⚪ OPTIONS_WRITE — `class/admin/class-api.php:2077` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -2077 +2077 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'page_on_front', $post_id );
```

### ⚪ OPTIONS_WRITE — `class/admin/class-api.php:2081` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -2081 +2081 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocommerce_cart_page_id', $post_id );
```

### ⚪ OPTIONS_WRITE — `class/admin/class-api.php:2085` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -2085 +2085 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocommerce_checkout_page_id', $post_id );
```

### ⚪ OPTIONS_WRITE — `class/admin/class-api.php:2089` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -2089 +2089 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocommerce_myaccount_page_id', $post_id );
```

### ⚪ OPTIONS_WRITE — `class/admin/class-api.php:2093` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -2093 +2093 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'woocommerce_shop_page_id', $post_id );
```

### 🟣 BROKEN_ACCESS_CONTROL — `class/banner/class-banner.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:jkit_notice_banner_close`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax close() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `class/banner/class-banner.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:jkit_notice_banner_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax review() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `class/banner/class-banner.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:jkit_notice_banner_upgrade_close`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax close_banner_upgrade() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `class/admin/class-api.php:495` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -495 +495 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include   = sanitize_text_field( $request->get_param( 'include' ) );
```

### ⚫ LFI — `class/admin/class-api.php:605` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -605 +605 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include  = sanitize_text_field( $request->get_param( 'include' ) );
```

### ⚫ LFI — `class/admin/class-api.php:694` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -694 +694 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include   = sanitize_text_field( $request->get_param( 'include' ) );
```

### ⚫ LFI — `class/admin/class-api.php:789` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -789 +789 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include = sanitize_text_field( $request->get_param( 'include' ) );
```

### ⚫ LFI — `class/admin/class-api.php:874` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -874 +874 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include = sanitize_text_field( $request->get_param( 'include' ) );
```

---

```
======================================
Round Summary

Target:          jeg-elementor-kit
Version:         3.2.10
Finding:         content_delete via wp_delete_post
Status:          likely_true_positive
Candidates:      16  FalsePositives(x-verified): 5
Root Cause:      $sucess = wp_delete_post( $post_id, true );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
