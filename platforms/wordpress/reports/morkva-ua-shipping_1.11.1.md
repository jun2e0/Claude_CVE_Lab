# Vulnerability Scan Report — `morkva-ua-shipping` v1.11.1

- Generated: 2026-07-26 04:35:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6cbb5fff7317e5290709c5b11cc37f318700b0cc05757a6467bce17eca22ca63`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟡 LFI — `classes/shipping_methods/mrkv-ua-shipping-methods-ajax.php:518` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/shipping_methods/mrkv-ua-shipping-methods-ajax.php
+++ b/classes/shipping_methods/mrkv-ua-shipping-methods-ajax.php
@@ -518 +518 @@
+// FIX: use an allowlist; validate_file($current_ship_key) and restrict to a known base dir
 require_once MRKV_UA_SHIPPING_PLUGIN_PATH . 'classes/shipping_methods/' . $current_ship_key . '/api/mrkv-ua-shipping-api-' . $current_ship_key . '.php';
```

### 🟡 LFI — `classes/shipping_methods/mrkv-ua-shipping-methods-ajax.php:525` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/shipping_methods/mrkv-ua-shipping-methods-ajax.php
+++ b/classes/shipping_methods/mrkv-ua-shipping-methods-ajax.php
@@ -525 +525 @@
+// FIX: use an allowlist; validate_file($current_ship_key) and restrict to a known base dir
 require_once MRKV_UA_SHIPPING_PLUGIN_PATH . 'classes/shipping_methods/' . $current_ship_key . '/invoice/mrkv-ua-shipping-' . $current_ship_key . '-invoice.php';
```

### 🟡 SSRF — `templates/orders/mrkv-ua-ship-ukr-poshta-pdf.php:41` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/orders/mrkv-ua-ship-ukr-poshta-pdf.php
+++ b/templates/orders/mrkv-ua-ship-ukr-poshta-pdf.php
@@ -41 +41 @@
+// FIX: wp_http_validate_url( $mrkv_ua_shipping_response ) + host allowlist before the request
 $mrkv_ua_shipping_response = wp_remote_get( esc_url_raw( $mrkv_ua_shipping_url ), $mrkv_ua_shipping_args );
```

## Cross-verified false positives

### ⚫ LFI — `classes/blocks/mrkv-ua-shipping-blocks-validation.php:140` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/blocks/mrkv-ua-shipping-blocks-validation.php
+++ b/classes/blocks/mrkv-ua-shipping-blocks-validation.php
@@ -140 +140 @@
+                // FIX: use an allowlist; validate_file($raw_body) and restrict to a known base dir
                 $raw_body = file_get_contents( 'php://input' );
```

### ⚫ XSS — `classes/shipping_methods/mrkv-ua-shipping-methods-ajax.php:531` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/shipping_methods/mrkv-ua-shipping-methods-ajax.php
+++ b/classes/shipping_methods/mrkv-ua-shipping-methods-ajax.php
@@ -531 +531 @@
+// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($result);
```

### ⚫ SSRF — `classes/shipping_methods/nova-poshta/ajax/mrkv-ua-shipping-methods-ajax-nova.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/shipping_methods/nova-poshta/ajax/mrkv-ua-shipping-methods-ajax-nova.php
+++ b/classes/shipping_methods/nova-poshta/ajax/mrkv-ua-shipping-methods-ajax-nova.php
@@ -182 +182 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get('https://np.morkva.co.ua/api.php', [
```

### ⚫ SSRF — `classes/shipping_methods/nova-poshta/ajax/mrkv-ua-shipping-methods-ajax-nova.php:301` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/shipping_methods/nova-poshta/ajax/mrkv-ua-shipping-methods-ajax-nova.php
+++ b/classes/shipping_methods/nova-poshta/ajax/mrkv-ua-shipping-methods-ajax-nova.php
@@ -301 +301 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get('https://np.morkva.co.ua/api.php', [
```

---

```
======================================
Round Summary

Target:          morkva-ua-shipping
Version:         1.11.1
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 4
Root Cause:      require_once MRKV_UA_SHIPPING_PLUGIN_PATH . 'classes/shipping_methods/' . $curre
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
