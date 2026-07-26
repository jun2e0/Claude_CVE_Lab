# Vulnerability Scan Report — `eupago-gateway-for-woocommerce` v4.7.4

- Generated: 2026-07-26 11:51:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2d2ba41603780ba46face561ae6ea7df25d594db77e49ee17313a9fab5e287ba`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/hooks/hooks-refund.php:108` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/hooks/hooks-refund.php
+++ b/includes/hooks/hooks-refund.php
@@ -108 +108 @@
+// FIX: wp_http_validate_url( $newResponse ) + host allowlist before the request
 $newResponse = curl_exec($newCh);
```

### 🟡 SSRF — `includes/views/eupago-admin-page.php:247` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/views/eupago-admin-page.php
+++ b/includes/views/eupago-admin-page.php
@@ -247 +247 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(site_url('/wp-content/plugins/eupago-gateway-for-woocommerce/includes/views/info-script.php'), [
```

### 🔵 XSS — `eupago-gateway-for-woocommerce.php:668` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/eupago-gateway-for-woocommerce.php
+++ b/eupago-gateway-for-woocommerce.php
@@ -668 +668 @@
+                    // FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<a class="button generate-ref" href="' . wp_nonce_url(admin_url('admin-ajax.php?action=generate_ref&order_id=' . $order_id), 'generate_ref_' . $id) . '">' . $button_text . '</a>';
```

## Cross-verified false positives

### ⚫ LFI — `includes/class-wc-eupago-callback.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-eupago-callback.php
+++ b/includes/class-wc-eupago-callback.php
@@ -82 +82 @@
+                // FIX: use an allowlist; validate_file($post_body) and restrict to a known base dir
                 $post_body = json_decode(file_get_contents('php://input'), true);
```

### ⚫ SSRF — `eupago-gateway-for-woocommerce.php:996` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/eupago-gateway-for-woocommerce.php
+++ b/eupago-gateway-for-woocommerce.php
@@ -996 +996 @@
+// FIX: wp_http_validate_url( $auth_response ) + host allowlist before the request
 $auth_response = wp_remote_post($url, $auth_args);
```

### ⚫ SSRF — `eupago-gateway-for-woocommerce.php:1027` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/eupago-gateway-for-woocommerce.php
+++ b/eupago-gateway-for-woocommerce.php
@@ -1027 +1027 @@
+// FIX: wp_http_validate_url( $webhook_response ) + host allowlist before the request
 $webhook_response = wp_remote_post($newUrl, $webhook_args);
```

### ⚫ SSRF — `eupago-gateway-for-woocommerce.php:1082` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/eupago-gateway-for-woocommerce.php
+++ b/eupago-gateway-for-woocommerce.php
@@ -1082 +1082 @@
+// FIX: wp_http_validate_url( $auth_response ) + host allowlist before the request
 $auth_response = wp_remote_post($url, $auth_args);
```

### ⚫ SSRF — `eupago-gateway-for-woocommerce.php:1108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/eupago-gateway-for-woocommerce.php
+++ b/eupago-gateway-for-woocommerce.php
@@ -1108 +1108 @@
+// FIX: wp_http_validate_url( $info_response ) + host allowlist before the request
 $info_response = wp_remote_post($newUrl, $info_args);
```

### ⚫ XSS — `includes/hooks/hooks-refund.php:185` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/hooks/hooks-refund.php
+++ b/includes/hooks/hooks-refund.php
@@ -185 +185 @@
+      // FIX: esc_html( $_GET['post'] )   /* or esc_attr / wp_kses_post depending on context */
       <p><input class="eupago-field" type="text" name="refund_amount" value="<?php echo esc_attr(get_post_meta($_GET['post'], '_order_total', true)); ?>" placeholder="<?php esc_html_e('Amount', 'eupago-gateway-for-woocommerce'); ?>"></p>
```

---

```
======================================
Round Summary

Target:          eupago-gateway-for-woocommerce
Version:         4.7.4
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 6
Root Cause:      $newResponse = curl_exec($newCh);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
