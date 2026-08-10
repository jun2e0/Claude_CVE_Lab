# Vulnerability Scan Report — `elementinvader-addons-for-elementor` v1.4.5

- Generated: 2026-08-10 04:18:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6f79990ff649012dc5219cdb8717d7b2518b875b7a73c795a280b61e8c403b4f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `modules/forms/ajax-handler.php:614` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:eli_forms_send_form`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_send_form() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['eli_forms_send_form'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `views/search_form/widget_layout.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/search_form/widget_layout.php
+++ b/views/search_form/widget_layout.php
@@ -32 +32 @@
+                    // FIX: esc_html( $settings['special_result_page'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" class="eli_f_field" name="<?php echo esc_attr((!empty($settings['special_result_page'])) ? 'search' : 's'); ?>" id="s" placeholder="<?php echo esc_attr($settings['field_search_placeholder_text']); ?>" value="<?php echo esc_attr((isset($_GET['search'])) ? esc_attr(sanitize_text_field(wp_unslash($_GET['search']))) : esc_attr(get_search_query())); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only search parameter.?>" />
```

---

```
======================================
Round Summary

Target:          elementinvader-addons-for-elementor
Version:         1.4.5
Finding:         broken_access_control via unauth-ajax:eli_forms_send_form
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      eli_forms_send_form -> ajax_send_form()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
