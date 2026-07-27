# Vulnerability Scan Report — `wp-subscribe-form` v1.6.2

- Generated: 2026-07-26 23:58:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `92421c8aa119a1d82960275d5d1df4d7574a7ff8f330739992ea90ceac278f10`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 7 |
| 🟢 likely_true_positive_dataflow | 7 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `includes/sfba-ajax-handler.php:117` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/sfba-ajax-handler.php
+++ b/includes/sfba-ajax-handler.php
@@ -117 +117 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $check_existing )   /* never interpolate raw */
 $check_existing = $wpdb->get_results(
```

### 🟡 XSS — `includes/sfba-support-page.php:464` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/sfba-support-page.php
+++ b/includes/sfba-support-page.php
@@ -464 +464 @@
+// FIX: esc_html( $sr )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" id="name" name="name" value="<?php echo ($sr && !$cf['form_ok']) ? $cf['posted_form_data']['name'] : '' ?>" placeholder="John Doe" required autofocus />
```

### 🟡 XSS — `includes/sfba-support-page.php:470` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/sfba-support-page.php
+++ b/includes/sfba-support-page.php
@@ -470 +470 @@
+// FIX: esc_html( $sr )   /* or esc_attr / wp_kses_post depending on context */
 <input type="url" id="telephone" name="telephone" value="<?php echo ($sr && !$cf['form_ok']) ? $cf['posted_form_data']['telephone'] : '' ?>" required placeholder="http://www.yoursite.com" />
```

### 🟡 XSS — `includes/sfba-support-page.php:479` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/sfba-support-page.php
+++ b/includes/sfba-support-page.php
@@ -479 +479 @@
+// FIX: esc_html( $sr )   /* or esc_attr / wp_kses_post depending on context */
 <textarea id="message" name="message" placeholder="Your message must be greater than 20 charcters" required data-minlength="20"><?php echo ($sr && !$cf['form_ok']) ? $cf['posted_form_data']['message'] : '' ?></textarea>
```

### 🟡 LFI — `includes/sfba_subscriber_list.php:44` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/sfba_subscriber_list.php
+++ b/includes/sfba_subscriber_list.php
@@ -44 +44 @@
+// FIX: use an allowlist; validate_file($fd) and restrict to a known base dir
 if ($fd = fopen ($fullPath, "r")) {
```

### 🟡 LFI — `index.php:377` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -377 +377 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($file, "a")or die("Error Couldn't open $file for writing!");
```

### 🟡 LFI — `index.php:390` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -390 +390 @@
+// FIX: use an allowlist; validate_file($fd) and restrict to a known base dir
 if ($fd = fopen ($fullPath, "r")) {
```

### 🟢 XSS — `includes/sfba-custom-columns.php:27` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/sfba-custom-columns.php
+++ b/includes/sfba-custom-columns.php
@@ -27 +27 @@
+// FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span id="sfba-subscribe-shortcode-'.$post_id.'" style="font-size:16px;display:inline-block;padding-top:7px;">' . $sfba_cpt_generated_shortcode . '</span>';
```

### 🟢 XSS — `includes/sfba-custom-columns.php:33` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/sfba-custom-columns.php
+++ b/includes/sfba-custom-columns.php
@@ -33 +33 @@
+// FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span id="sfba-subscribe-shortcode-widget-'.$post_id.'" style="font-size:16px;display:inline-block;padding-top:7px;">' . $sfba_cpt_widget_generated_shortcode . '</span>';
```

### 🟢 XSS — `includes/sfba-post-meta-boxes.php:193` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/sfba-post-meta-boxes.php
+++ b/includes/sfba-post-meta-boxes.php
@@ -193 +193 @@
+// FIX: esc_html( $sfba_subscription_selection_dd )   /* or esc_attr / wp_kses_post depending on context */
 <option value="" <?php selected( $sfba_subscription_selection_dd, 'mail' ); ?> data-href="<?php echo P_UPGRADE_LINK; ?>">Sent to Mail  (Upgrade to Pro)</option>
```

### 🟢 XSS — `includes/sfba-post-meta-boxes.php:197` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/sfba-post-meta-boxes.php
+++ b/includes/sfba-post-meta-boxes.php
@@ -197 +197 @@
+// FIX: esc_html( $sfba_subscription_selection_dd )   /* or esc_attr / wp_kses_post depending on context */
 <option value="constantcontact" <?php selected( $sfba_subscription_selection_dd, 'constantcontact' ); ?> data-href="<?php echo P_UPGRADE_LINK; ?>">Constant Contact  (Upgrade to Pro)</option>
```

### 🟢 XSS — `includes/sfba-post-meta-boxes.php:201` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/sfba-post-meta-boxes.php
+++ b/includes/sfba-post-meta-boxes.php
@@ -201 +201 @@
+// FIX: esc_html( $sfba_subscription_selection_dd )   /* or esc_attr / wp_kses_post depending on context */
 <option value="mailerlite" <?php selected( $sfba_subscription_selection_dd, 'mailerlite' ); ?> data-href="<?php echo P_UPGRADE_LINK; ?>">MailerLite (Upgrade to Pro)</option>
```

### 🟢 LFI — `includes/sfba-post-meta-boxes.php:345` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/sfba-post-meta-boxes.php
+++ b/includes/sfba-post-meta-boxes.php
@@ -345 +345 @@
+// FIX: use an allowlist; validate_file($sfba_selected_form_template) and restrict to a known base dir
 <?php include( SFBA_PLUGIN_PATH . 'forms/'.$sfba_selected_form_template.'-options.php'); ?>
```

### 🟢 LFI — `includes/sfba-post-meta-boxes.php:349` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/sfba-post-meta-boxes.php
+++ b/includes/sfba-post-meta-boxes.php
@@ -349 +349 @@
+// FIX: use an allowlist; validate_file($sfba_selected_form_template) and restrict to a known base dir
 include( SFBA_PLUGIN_PATH . 'forms/'.$sfba_selected_form_template.'.php');
```

### ⚪ HEADER_INJECTION — `includes/sfba_support_process.php:89` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/sfba_support_process.php
+++ b/includes/sfba_support_process.php
@@ -89 +89 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
 		header('location: ' . $_SERVER['HTTP_REFERER']);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/sfba-ajax-handler.php:169` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sfba_ajax`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. unauth-ajax handler sfba_ajax_process() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['sfba'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/sfba-ajax-handler.php:168` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sfba_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Authenticated ajax sfba_ajax_process() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/update-form.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -40 +40 @@
+                // FIX: esc_html( $email )   /* or esc_attr / wp_kses_post depending on context */
                 <input id="folder_update_status" autocomplete="off" value="<?php echo esc_attr($email) ?>" placeholder="Email address">
```

---

```
======================================
Round Summary

Target:          wp-subscribe-form
Version:         1.6.2
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      17  FalsePositives(x-verified): 1
Root Cause:      $check_existing = $wpdb->get_results(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
