# Vulnerability Scan Report — `wp-ecommerce-paypal` v2.0.5

- Generated: 2026-07-26 02:52:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3c69d083948123d03a17e5ecd916e1196da82ee6a54a4a6c80ce73a1c1c95e13`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/ppcp.php:64` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ppcp.php
+++ b/includes/ppcp.php
@@ -64 +64 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `includes/ppcp_frontend.php:29` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ppcp_frontend.php
+++ b/includes/ppcp_frontend.php
@@ -29 +29 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `includes/ppcp_frontend.php:72` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ppcp_frontend.php
+++ b/includes/ppcp_frontend.php
@@ -72 +72 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `includes/stripe_connect.php:316` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/stripe_connect.php
+++ b/includes/stripe_connect.php
@@ -316 +316 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $stripe_connect_url, [
```

## Cross-verified false positives

### ⚫ XSS — `includes/admin_settings_page.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin_settings_page.php
+++ b/includes/admin_settings_page.php
@@ -18 +18 @@
+	    // FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
 	    <form method='post' action='<?php echo esc_url($_SERVER["REQUEST_URI"]); ?>' id="wpecpp-settings-form">
```

### ⚫ XSS — `includes/stripe_connect.php:354` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/stripe_connect.php
+++ b/includes/stripe_connect.php
@@ -354 +354 @@
+                // FIX: esc_html( $_GET['sk'] )   /* or esc_attr / wp_kses_post depending on context */
                 const stripe = Stripe('<?php echo esc_js( sanitize_text_field( wp_unslash( $_GET['sk'] ) ) ); ?>', {
```

### ⚫ XSS — `includes/stripe_connect.php:355` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/stripe_connect.php
+++ b/includes/stripe_connect.php
@@ -355 +355 @@
+                    // FIX: esc_html( $_GET['ai'] )   /* or esc_attr / wp_kses_post depending on context */
                     stripeAccount: '<?php echo esc_js( sanitize_text_field( wp_unslash( $_GET['ai'] ) ) ); ?>'
```

### ⚫ XSS — `includes/stripe_connect.php:358` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/stripe_connect.php
+++ b/includes/stripe_connect.php
@@ -358 +358 @@
+                    // FIX: esc_html( $_GET['si'] )   /* or esc_attr / wp_kses_post depending on context */
                     sessionId: '<?php echo esc_js( sanitize_text_field( wp_unslash( $_GET['si'] ) ) ); ?>'
```

---

```
======================================
Round Summary

Target:          wp-ecommerce-paypal
Version:         2.0.5
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 4
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
