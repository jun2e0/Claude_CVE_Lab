# Vulnerability Scan Report — `icegram-rainmaker` v1.3.21

- Generated: 2026-07-27 04:49:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `af8b29568b7c1b5efed2ff85bed1c5279dcd806245327f627a40ba8835e67ce4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 5 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `lite/classes/class-icegram-rainmaker.php:338` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-rainmaker.php
+++ b/lite/classes/class-icegram-rainmaker.php
@@ -338 +338 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 echo( $message );
```

### 🟠 XSS — `lite/classes/mailers/email_subscribers.php:54` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lite/classes/mailers/email_subscribers.php
+++ b/lite/classes/mailers/email_subscribers.php
@@ -54 +54 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

### 🟠 XSS — `lite/classes/mailers/mailchimp.php:100` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lite/classes/mailers/mailchimp.php
+++ b/lite/classes/mailers/mailchimp.php
@@ -100 +100 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

### 🟠 XSS — `lite/classes/mailers/mailpoet.php:56` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lite/classes/mailers/mailpoet.php
+++ b/lite/classes/mailers/mailpoet.php
@@ -56 +56 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

### 🟡 SSRF — `lite/classes/mailers/mailchimp.php:243` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lite/classes/mailers/mailchimp.php
+++ b/lite/classes/mailers/mailchimp.php
@@ -243 +243 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($this->api_url, array(
```

### 🟢 DESERIALIZE — `lite/classes/class-icegram-rainmaker.php:860` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-rainmaker.php
+++ b/lite/classes/class-icegram-rainmaker.php
@@ -860 +860 @@
+// FIX: json_decode($rm_raw_data) OR unserialize($rm_raw_data, ['allowed_classes' => false])
 $rm_raw_data = maybe_unserialize( get_post_meta( $post->ID, 'rm_raw_data', true ) );
```

### 🟢 SSRF — `lite/classes/feedback/class-ig-feedback.php:1699` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/lite/classes/feedback/class-ig-feedback.php
+++ b/lite/classes/feedback/class-ig-feedback.php
@@ -1699 +1699 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $this->get_api_url( $is_dev_mode ), $args );
```

### 🟢 XSS — `lite/classes/mailers/campaignmonitor.php:91` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lite/classes/mailers/campaignmonitor.php
+++ b/lite/classes/mailers/campaignmonitor.php
@@ -91 +91 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 <option value="<?php echo $id; ?>" <?php selected( $selected_list, $id, true ) ?>><?php echo $name; ?></option>
```

### 🟢 XSS — `lite/classes/mailers/hubspot.php:93` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lite/classes/mailers/hubspot.php
+++ b/lite/classes/mailers/hubspot.php
@@ -93 +93 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 <option value="<?php echo $id; ?>" <?php selected( $selected_list, $id, true ) ?>><?php echo $name; ?></option>
```

### 🟢 SSRF — `lite/classes/mailers/mailchimp.php:342` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $api_key)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/lite/classes/mailers/mailchimp.php
+++ b/lite/classes/mailers/mailchimp.php
@@ -342 +342 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url, array(
```

### 🔵 HEADER_INJECTION — `lite/classes/about-icegram-rainmaker.php:41` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches header, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lite/classes/about-icegram-rainmaker.php
+++ b/lite/classes/about-icegram-rainmaker.php
@@ -41 +41 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
 		header( 'Location: ' . $_SERVER['HTTP_REFERER'] );
```

### 🔵 XSS — `lite/classes/feedback/class-ig-feedback.php:220` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** auth, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 3 engines agree input reaches echo, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lite/classes/feedback/class-ig-feedback.php
+++ b/lite/classes/feedback/class-ig-feedback.php
@@ -220 +220 @@
+                                        // FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
                                         <meta http-equiv="refresh" content="0; url=<?php echo $url; ?>"/>
```

## Cross-verified false positives

### ⚫ SSRF — `lite/classes/class-icegram-rainmaker.php:330` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-rainmaker.php
+++ b/lite/classes/class-icegram-rainmaker.php
@@ -330 +330 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $url, $options );
```

### ⚫ SSRF — `lite/classes/mailers/mailchimp.php:57` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/lite/classes/mailers/mailchimp.php
+++ b/lite/classes/mailers/mailchimp.php
@@ -57 +57 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($api_url, array(
```

### ⚫ OPEN_REDIRECT — `lite/classes/about-icegram-rainmaker.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches header_location, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lite/classes/about-icegram-rainmaker.php
+++ b/lite/classes/about-icegram-rainmaker.php
@@ -41 +41 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 		header( 'Location: ' . $_SERVER['HTTP_REFERER'] );
```

---

```
======================================
Round Summary

Target:          icegram-rainmaker
Version:         1.3.21
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 3
Root Cause:      echo( $message );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
