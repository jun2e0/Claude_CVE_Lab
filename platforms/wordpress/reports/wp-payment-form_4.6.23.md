# Vulnerability Scan Report — `wp-payment-form` v4.6.23

- Generated: 2026-08-03 10:19:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d530c11a8fb9d1dd7c0b82e152216bcfb87cb82dc764f211ca23b8fe04097390`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `app/Http/Controllers/GlobalSettingsController.php:521` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/app/Http/Controllers/GlobalSettingsController.php
+++ b/app/Http/Controllers/GlobalSettingsController.php
@@ -521 +521 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $movefile = wp_handle_upload($uploadedfile, $upload_overrides);
```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Modules/PaymentMethods/Stripe/Stripe.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpf_save_stripe_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax savePaymentSettings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `app/Modules/PaymentMethods/Stripe/StripeListener.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Modules/PaymentMethods/Stripe/StripeListener.php
+++ b/app/Modules/PaymentMethods/Stripe/StripeListener.php
@@ -108 +108 @@
+        // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
         $body = @file_get_contents('php://input');
```

### ⚫ XSS — `app/Modules/Builder/Render.php:329` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Modules/Builder/Render.php
+++ b/app/Modules/Builder/Render.php
@@ -329 +329 @@
+                // FIX: esc_html( $currentUrl )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" name="__wpf_current_url" value="<?php echo esc_url($currentUrl); ?>">
```

---

```
======================================
Round Summary

Target:          wp-payment-form
Version:         4.6.23
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      $movefile = wp_handle_upload($uploadedfile, $upload_overrides);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
