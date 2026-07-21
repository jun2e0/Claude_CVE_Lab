# Vulnerability Scan Report — `mage-eventpress` v5.3.7

- Generated: 2026-07-21 15:28:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5783d357d069c2fcdeec128deb5b17270cd997c951812fb2e07af0e5ec425008`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 4 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `lib/classes/EDD_SL_Plugin_Updater.php:525` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/classes/EDD_SL_Plugin_Updater.php
+++ b/lib/classes/EDD_SL_Plugin_Updater.php
@@ -525 +525 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request    = wp_remote_post( $this->api_url, array( 'timeout' => 15, 'sslverify' => $verify_ssl, 'body' => $api_params ) );
```

### 🟡 DESERIALIZE — `lib/classes/EDD_SL_Plugin_Updater.php:532` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/classes/EDD_SL_Plugin_Updater.php
+++ b/lib/classes/EDD_SL_Plugin_Updater.php
@@ -532 +532 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### 🟢 XSS — `inc/mep_functions.php:5095` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/mep_functions.php
+++ b/inc/mep_functions.php
@@ -5095 +5095 @@
+// FIX: esc_html( $start_datetime )   /* or esc_attr / wp_kses_post depending on context */
 <p><?php echo get_mep_datetime( $start_datetime, 'date-text' ) . ' ' . get_mep_datetime( $start_datetime, 'time' ); ?> - <?php if ( $start_date != $end_date ) {
```

### 🟢 XSS — `inc/mep_functions.php:5121` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/mep_functions.php
+++ b/inc/mep_functions.php
@@ -5121 +5121 @@
+// FIX: esc_html( $start_datetime )   /* or esc_attr / wp_kses_post depending on context */
 <p><?php echo get_mep_datetime( $start_datetime, 'date-text' ) . ' ' . get_mep_datetime( $start_datetime, 'time' ); ?> - <?php if ( $start_date != $end_date ) {
```

### 🟢 XSS — `inc/mep_functions.php:5135` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/mep_functions.php
+++ b/inc/mep_functions.php
@@ -5135 +5135 @@
+// FIX: esc_html( $start_datetime )   /* or esc_attr / wp_kses_post depending on context */
 <p><?php echo get_mep_datetime( $start_datetime, 'date-text' ) . ' ' . get_mep_datetime( $start_datetime, 'time' ); ?> - <?php if ( $start_date != $end_date ) {
```

### 🔵 DESERIALIZE — `lib/classes/class-meta-box.php:217` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/lib/classes/class-meta-box.php
+++ b/lib/classes/class-meta-box.php
@@ -217 +217 @@
+																	// FIX: json_decode($option_value) OR unserialize($option_value, ['allowed_classes' => false])
 																	$option_value = maybe_unserialize($option_value);
```

### ⚪ XSS — `admin/settings/MPWEM_Faq_Settings.php:176` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/settings/MPWEM_Faq_Settings.php
+++ b/admin/settings/MPWEM_Faq_Settings.php
@@ -176 +176 @@
+                                        // FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
                                         echo apply_filters( 'the_content', $content );
```

### ⚪ XSS — `admin/settings/MPWEM_Timeline_Details.php:179` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/settings/MPWEM_Timeline_Details.php
+++ b/admin/settings/MPWEM_Timeline_Details.php
@@ -179 +179 @@
+									// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 									<?php echo apply_filters( 'the_content', $content ); ?>
```

### ⚪ DESERIALIZE — `lib/classes/class-meta-box.php:274` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/classes/class-meta-box.php
+++ b/lib/classes/class-meta-box.php
@@ -274 +274 @@
+					// FIX: json_decode($option['value']) OR unserialize($option['value'], ['allowed_classes' => false])
 					$option['value']      = is_serialized($option_value) ? maybe_unserialize($option_value) : $option_value;
```

### ⚪ DESERIALIZE — `lib/classes/class-taxonomy-edit.php:65` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/classes/class-taxonomy-edit.php
+++ b/lib/classes/class-taxonomy-edit.php
@@ -65 +65 @@
+				// FIX: json_decode($option['value']) OR unserialize($option['value'], ['allowed_classes' => false])
 				$option['value']      = is_serialized( $option_value ) ? maybe_unserialize( $option_value ) : $option_value;
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/mep_functions.php:4796` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mep_event_list_date_schedule`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler mep_event_list_date_schedule() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/MPWEM_Calendar.php:560` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mep_calendar_get_events`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler get_events() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['mep_calendar_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/MPWEM_Hooks.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mep_submit_rsvp`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler mep_submit_rsvp() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['mep_rsvp_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/MPWEM_Woo_Installer.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mpwem_dismiss_woocommerce_installer`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_installer() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `admin/MPWEM_Event_Lists.php:453` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/MPWEM_Event_Lists.php
+++ b/admin/MPWEM_Event_Lists.php
@@ -453 +453 @@
+// FIX: json_decode($new_post_id) OR unserialize($new_post_id, ['allowed_classes' => false])
 add_post_meta( $new_post_id, $key, maybe_unserialize( $value ) );
```

### ⚫ XSS — `inc/mep_functions.php:3600` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/mep_functions.php
+++ b/inc/mep_functions.php
@@ -3600 +3600 @@
+                                        // FIX: esc_html( $start_date )   /* or esc_attr / wp_kses_post depending on context */
                                         <option value="<?php echo mep_esc_html( $start_date ); ?>" <?php if ( isset( $_GET['date'] ) && ! empty( $_GET['date'] ) ) {
```

### ⚫ XSS — `inc/mep_functions.php:3601` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/mep_functions.php
+++ b/inc/mep_functions.php
@@ -3601 +3601 @@
+											// FIX: esc_html( $start_date )   /* or esc_attr / wp_kses_post depending on context */
 											echo strtotime( $start_date ) == sanitize_text_field( $_GET['date'] ) ? 'selected' : "";
```

### ⚫ XSS — `inc/mep_functions.php:3613` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/mep_functions.php
+++ b/inc/mep_functions.php
@@ -3613 +3613 @@
+                                        // FIX: esc_html( $start_date )   /* or esc_attr / wp_kses_post depending on context */
                                         <option value="<?php echo esc_attr( $start_date ); ?>" <?php if ( isset( $_GET['date'] ) && ! empty( $_GET['date'] ) ) {
```

### ⚫ XSS — `inc/mep_functions.php:3614` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/mep_functions.php
+++ b/inc/mep_functions.php
@@ -3614 +3614 @@
+											// FIX: esc_html( $start_date )   /* or esc_attr / wp_kses_post depending on context */
 											echo mep_esc_html( strtotime( $start_date ) ) == sanitize_text_field( $_GET['date'] ) ? 'selected' : "";
```

### ⚫ XSS — `inc/mep_functions.php:4999` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/mep_functions.php
+++ b/inc/mep_functions.php
@@ -4999 +4999 @@
+		// FIX: esc_html( $names )   /* or esc_attr / wp_kses_post depending on context */
 		echo esc_html( implode( ', ', $names ) );
```

---

```
======================================
Round Summary

Target:          mage-eventpress
Version:         5.3.7
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      14  FalsePositives(x-verified): 6
Root Cause:      $request    = wp_remote_post( $this->api_url, array( 'timeout' => 15, 'sslverify
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
