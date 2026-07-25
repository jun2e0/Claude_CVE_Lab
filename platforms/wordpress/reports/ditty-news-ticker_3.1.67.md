# Vulnerability Scan Report — `ditty-news-ticker` v3.1.67

- Generated: 2026-07-25 16:53:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c63a5e5e756b141e93b0a8f8471ce985168707681e91c9c8b7a100911d7fa0f8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 5 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `legacy/inc/admin/meta-boxes.php:89` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/legacy/inc/admin/meta-boxes.php
+++ b/legacy/inc/admin/meta-boxes.php
@@ -89 +89 @@
+						// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input type="hidden" name="_mtphr_dnt_type" value="'.$type.'" />';
```

### 🟢 XSS — `legacy/inc/admin/edit-columns.php:49` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/legacy/inc/admin/edit-columns.php
+++ b/legacy/inc/admin/edit-columns.php
@@ -49 +49 @@
+// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 echo "<a href='edit.php?post_type={$post->post_type}&dnt_type={$meta}'>".$label."</a>";
```

### 🟢 XSS — `legacy/inc/admin/edit-columns.php:64` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/legacy/inc/admin/edit-columns.php
+++ b/legacy/inc/admin/edit-columns.php
@@ -64 +64 @@
+// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 echo "<a href='edit.php?post_type={$post->post_type}&dnt_mode={$meta}'>".$label."</a>";
```

### 🟢 XSS — `legacy/inc/admin/fields/helpers.php:223` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $id)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/legacy/inc/admin/fields/helpers.php
+++ b/legacy/inc/admin/fields/helpers.php
@@ -223 +223 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_get_attachment_image( $id, array( 300, 80 ) );
```

### 🟢 XSS — `legacy/inc/admin/meta-boxes.php:102` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/legacy/inc/admin/meta-boxes.php
+++ b/legacy/inc/admin/meta-boxes.php
@@ -102 +102 @@
+// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 echo '<a href="#'.$i.'" metabox="'.$metabox_id.'" class="mtphr-dnt-type-toggle mtphr-dnt-button button'.$selected.'">'.$icon.$button.'</a>&nbsp;';
```

### 🟢 XSS — `legacy/inc/admin/meta-boxes.php:137` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/legacy/inc/admin/meta-boxes.php
+++ b/legacy/inc/admin/meta-boxes.php
@@ -137 +137 @@
+// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 echo '<a href="#'.$i.'" metabox="'.$metabox_id.'" class="mtphr-dnt-mode-toggle mtphr-dnt-button button'.$selected.'">'.$icon.$button.'</a>&nbsp;';
```

### 🔵 LFI — `includes/admin/export.php:623` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/export.php
+++ b/includes/admin/export.php
@@ -623 +623 @@
+	// FIX: use an allowlist; validate_file($json_data) and restrict to a known base dir
 	$json_data = file_get_contents( $_FILES['ditty_import_posts']['tmp_name'] );
```

### 🔵 XSS — `legacy/eddsl/eddsl.php:203` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/eddsl/eddsl.php
+++ b/legacy/eddsl/eddsl.php
@@ -203 +203 @@
+		// FIX: esc_html( $slug )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="submit" class="button-secondary ditty-news-ticker-license-deactivate" data-slug="<?php echo $slug; ?>" value="<?php echo mtphr_dnt_string('deactivate_license'); ?>"/>
```

### 🔵 XSS — `legacy/eddsl/eddsl.php:207` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/eddsl/eddsl.php
+++ b/legacy/eddsl/eddsl.php
@@ -207 +207 @@
+		// FIX: esc_html( $activate_class )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="submit" class="ditty-news-ticker-license-activate<?php echo $activate_class; ?>" data-slug="<?php echo $slug; ?>" value="<?php echo mtphr_dnt_string($activate_string); ?>"/>
```

### 🔵 XSS — `legacy/eddsl/eddsl.php:407` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/eddsl/eddsl.php
+++ b/legacy/eddsl/eddsl.php
@@ -407 +407 @@
+		// FIX: esc_html( $slugs )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div id="ditty-news-ticker-license-notice" class="notice notice-warning is-dismissible" data-slugs="'.implode(',', $slugs).'">';
```

### 🟣 BROKEN_ACCESS_CONTROL — `legacy/eddsl/eddsl.php:439` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mtphr_dnt_license_bug_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax mtphr_dnt_license_bug_dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `legacy/eddsl/eddsl.php:536` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mtphr_dnt_license_deactivate_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax mtphr_dnt_license_deactivate_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `legacy/eddsl/eddsl.php:629` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mtphr_dnt_license_activate_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax mtphr_dnt_license_activate_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `legacy/eddsl/eddsl.php:490` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/legacy/eddsl/eddsl.php
+++ b/legacy/eddsl/eddsl.php
@@ -490 +490 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://www.metaphorcreations.com', array( 'timeout' => 15, 'sslverify' => false, 'body' => $api_params ) );
```

### ⚫ SSRF — `legacy/eddsl/eddsl.php:583` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/legacy/eddsl/eddsl.php
+++ b/legacy/eddsl/eddsl.php
@@ -583 +583 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://www.metaphorcreations.com', array( 'timeout' => 15, 'sslverify' => false, 'body' => $api_params ) );
```

### ⚫ XSS — `includes/class-ditty-extensions.php:366` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-ditty-extensions.php
+++ b/includes/class-ditty-extensions.php
@@ -366 +366 @@
+						// FIX: esc_html( $init_panel )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<div class="ditty-extension__panels" data-init_panel="' . esc_attr( $init_panel ) . '">';
```

### ⚫ XSS — `legacy/eddsl/eddsl.php:202` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/legacy/eddsl/eddsl.php
+++ b/legacy/eddsl/eddsl.php
@@ -202 +202 @@
+		// FIX: esc_html( $slug )   /* or esc_attr / wp_kses_post depending on context */
 		<input class="mtphr_dnt_license_key regular-text" name="mtphr_edd_licenses[<?php echo $slug; ?>]" type="text" class="regular-text" placeholder="<?php _e('Add your license key here', 'ditty-news-ticker'); ?>" value="<?php esc_attr_e( $license ); ?>" />
```

---

```
======================================
Round Summary

Target:          ditty-news-ticker
Version:         3.1.67
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      13  FalsePositives(x-verified): 4
Root Cause:      echo '<input type="hidden" name="_mtphr_dnt_type" value="'.$type.'" />';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
