# Vulnerability Scan Report — `live-composer-page-builder` v2.1.18

- Generated: 2026-07-26 04:15:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `95de706669e3bf61bfd4da74805415a9b72d66402f4cbdb0b16ba91048679d73`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 8 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/ajax.php:537` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ajax.php
+++ b/includes/ajax.php
@@ -537 +537 @@
+// FIX: esc_html( $response_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $response_json;
```

### 🟡 XSS — `includes/ajax.php:576` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ajax.php
+++ b/includes/ajax.php
@@ -576 +576 @@
+// FIX: esc_html( $response_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $response_json;
```

### 🟡 XSS — `includes/ajax.php:638` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ajax.php
+++ b/includes/ajax.php
@@ -638 +638 @@
+// FIX: esc_html( $response_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $response_json;
```

### 🟡 XSS — `includes/ajax.php:713` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ajax.php
+++ b/includes/ajax.php
@@ -713 +713 @@
+// FIX: esc_html( $response_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $response_json;
```

### 🟡 XSS — `includes/ajax.php:787` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ajax.php
+++ b/includes/ajax.php
@@ -787 +787 @@
+// FIX: esc_html( $response_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $response_json;
```

### 🟡 SSRF — `includes/plugin-updates/lc-plugins-updater.class.php:416` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-updates/lc-plugins-updater.class.php
+++ b/includes/plugin-updates/lc-plugins-updater.class.php
@@ -416 +416 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request    = wp_remote_post( $this->api_url, array( 'timeout' => 15, 'sslverify' => $verify_ssl, 'body' => $api_params ) );
```

### 🟡 DESERIALIZE — `includes/plugin-updates/lc-plugins-updater.class.php:424` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-updates/lc-plugins-updater.class.php
+++ b/includes/plugin-updates/lc-plugins-updater.class.php
@@ -424 +424 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### 🟡 XSS — `includes/plugin-updates/lc-plugins-updater.class.php:440` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-updates/lc-plugins-updater.class.php
+++ b/includes/plugin-updates/lc-plugins-updater.class.php
@@ -440 +440 @@
+// FIX: esc_html( $version_info )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div style="background:#fff;padding:10px;">' . $version_info->sections['changelog'] . '</div>';
```

### 🟢 XSS — `includes/css-generation.php:312` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/css-generation.php
+++ b/includes/css-generation.php
@@ -312 +312 @@
+// FIX: esc_html( $dslc_css_style )   /* or esc_attr / wp_kses_post depending on context */
 echo $dslc_css_style;
```

### 🟢 XSS — `modules/tp-content/module.php:8794` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/tp-content/module.php
+++ b/modules/tp-content/module.php
@@ -8794 +8794 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'the_content', $content );
```

### 🟢 XSS — `modules/tp-content/module.php:8799` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/tp-content/module.php
+++ b/modules/tp-content/module.php
@@ -8799 +8799 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

### 🔵 XSS — `modules/loops/module.php:6148` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (auth, capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/loops/module.php
+++ b/modules/loops/module.php
@@ -6148 +6148 @@
+				// FIX: esc_html( $is_editor )   /* or esc_attr / wp_kses_post depending on context */
 				if ( $is_editor ) echo '</div>'; // Close single editor wrapper
```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/downloads/inc/ajax.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:dslc-download-count-increment`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler dslc_dlm_count_increment() reads/renders post content or meta, writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/downloads/inc/ajax.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dslc-download-count-increment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax dslc_dlm_count_increment() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/display-functions.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/display-functions.php
+++ b/includes/display-functions.php
@@ -69 +69 @@
+			// FIX: esc_html( $_GET['page_id'] )   /* or esc_attr / wp_kses_post depending on context */
 			<div class="dslca-container dslca-state-off" data-post-id="<?php echo intval( $_GET['page_id'] ); ?>">
```

---

```
======================================
Round Summary

Target:          live-composer-page-builder
Version:         2.1.18
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      14  FalsePositives(x-verified): 1
Root Cause:      echo $response_json;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
