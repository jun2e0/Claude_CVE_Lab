# Vulnerability Scan Report — `customer-reviews-collector-for-woocommerce` v4.7.6

- Generated: 2026-07-27 02:08:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a542bdc23c6ea2feb59e60f24553f94de309b1595aecebdcd5646e7a214496b8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `admin.php:147` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -147 +147 @@
+// FIX: use an allowlist; validate_file($pluginManagerInstance) and restrict to a known base dir
 <?php include($pluginManagerInstance->get_plugin_dir() . 'tabs' . DIRECTORY_SEPARATOR . $selectedTab . '.php'); ?>
```

## Cross-verified false positives

### ⚫ XSS — `customer-reviews-collector-for-woocommerce.php:146` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/customer-reviews-collector-for-woocommerce.php
+++ b/customer-reviews-collector-for-woocommerce.php
@@ -146 +146 @@
+// FIX: esc_html( $trustindex_collector )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_kses($trustindex_collector->getEmailHtml(wp_unslash($_POST['email-text']), wp_unslash($_POST['email-footer-text']), $_POST), TrustindexCollectorPlugin::$allowedEmailHtmlTags);
```

---

```
======================================
Round Summary

Target:          customer-reviews-collector-for-woocommerce
Version:         4.7.6
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      <?php include($pluginManagerInstance->get_plugin_dir() . 'tabs' . DIRECTORY_SEPA
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
