# Vulnerability Scan Report — `wp-social` v3.2.0

- Generated: 2026-07-26 13:17:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c22d1ae2b425f1cde37874684d696153f43d71848a7ed0382f4e96b85605ced4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟢 HEADER_INJECTION — `inc/counter.php:238` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/inc/counter.php
+++ b/inc/counter.php
@@ -238 +238 @@
+// FIX: strip CR/LF and sanitize before header( $redirect_url )
 header("Location: $redirect_url");
```

## Cross-verified false positives

### ⚫ SSRF — `inc/counter.php:227` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/counter.php
+++ b/inc/counter.php
@@ -227 +227 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post('https://api.twitter.com/oauth2/token', $args);
```

### ⚫ SSRF — `template/admin/counter/providers-counter.php:315` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/template/admin/counter/providers-counter.php
+++ b/template/admin/counter/providers-counter.php
@@ -315 +315 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post('https://www.linkedin.com/oauth/v2/accessToken', $args);
```

### ⚫ SSRF — `template/admin/counter/providers-counter.php:354` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/template/admin/counter/providers-counter.php
+++ b/template/admin/counter/providers-counter.php
@@ -354 +354 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post('https://dribbble.com/oauth/token', $args);
```

### ⚫ OPEN_REDIRECT — `inc/counter.php:238` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/inc/counter.php
+++ b/inc/counter.php
@@ -238 +238 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 header("Location: $redirect_url");
```

### ⚫ OPEN_REDIRECT — `inc/counter.php:328` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/inc/counter.php
+++ b/inc/counter.php
@@ -328 +328 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $tiktok_login_url, home_url() ) )
 wp_redirect($tiktok_login_url);
```

### ⚫ XSS — `lib/onboard/views/settings-sections/widgets.php:8` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/onboard/views/settings-sections/widgets.php
+++ b/lib/onboard/views/settings-sections/widgets.php
@@ -8 +8 @@
+// FIX: esc_html( $_GET['wp-social-met-onboard-steps'] )   /* or esc_attr / wp_kses_post depending on context */
 <div class="wslu-admin-fields-container <?php echo esc_attr(isset($_GET['wp-social-met-onboard-steps']) && sanitize_text_field($_GET['wp-social-met-onboard-steps']) == 'loaded' ? 'wslu-admin-widgets-container' : 'wslu-admin-widget-list'); ?>">
```

### ⚫ XSS — `template/admin/counter/providers-counter.php:585` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/template/admin/counter/providers-counter.php
+++ b/template/admin/counter/providers-counter.php
@@ -585 +585 @@
+        // FIX: esc_html( $getType )   /* or esc_attr / wp_kses_post depending on context */
         <div class="xs-backdrop <?php echo esc_attr(strlen($getType) > 1 && isset($_GET['code']) ? 'is-open' : ''); ?>"></div>
```

---

```
======================================
Round Summary

Target:          wp-social
Version:         3.2.0
Finding:         header_injection via header
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 7
Root Cause:      header("Location: $redirect_url");
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
