# Vulnerability Scan Report — `adapta-rgpd` v1.3.9

- Generated: 2026-08-02 07:17:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0296567e7c3faf397711e0f5a2678ecd831300a652d2da1d0096fd5a69bd97f2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/class-integration.php:989` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-integration.php
+++ b/includes/class-integration.php
@@ -989 +989 @@
+// FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
 echo (get_post_meta($order->get_id(), 'wc_gdprpromo_checkbox', true) === "1") ? __('Sí', 'argpd') : __('No', 'argpd');
```

### 🟢 XSS — `includes/class-integration.php:1008` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-integration.php
+++ b/includes/class-integration.php
@@ -1008 +1008 @@
+// FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
 echo ( get_post_meta($order->get_id(), 'wc_gdprpromo_checkbox', true) === "1" ) ? __('Sí', 'argpd') : __('No', 'argpd');
```

## Cross-verified false positives

### ⚫ SSRF — `includes/class-integration.php:314` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-integration.php
+++ b/includes/class-integration.php
@@ -314 +314 @@
+// FIX: wp_http_validate_url( $consent_response ) + host allowlist before the request
 $consent_response = wp_remote_post( "https://superapis.es/legaltech360/api/v1/consents/consent", $args );
```

### ⚫ SSRF — `includes/class-ui.php:2719` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-ui.php
+++ b/includes/class-ui.php
@@ -2719 +2719 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post ($url, $args);
```

---

```
======================================
Round Summary

Target:          adapta-rgpd
Version:         1.3.9
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      echo (get_post_meta($order->get_id(), 'wc_gdprpromo_checkbox', true) === "1") ? 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
