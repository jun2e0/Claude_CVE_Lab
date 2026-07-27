# Vulnerability Scan Report — `post-carousel` v4.0.5

- Generated: 2026-07-27 00:32:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bda4ebc8e510c02efef189a5254d28ebcafcd72e362645f7523fbfe25fdc50a2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 7 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `blocks/class-smart-post-show-blocks.php:186` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sp_handle_post_id`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. unauth-ajax handler sp_handle_post_id_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['sp_smart_post_block_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/Admin_Notices.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:spsp_dismiss_blocks_promo_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_blocks_promo_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/Admin_Notices.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:spsp_dismiss_blocks_promo_modal`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_blocks_promo_modal() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `blocks/includes/class-smart-post-block-query.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sp_smart_post_block_all_post_query`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler sp_smart_post_block_all_post_query() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['sp_smart_post_block_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `blocks/includes/class-smart-post-block-query.php:64` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sp_smart_post_block_meta_data_query`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler sp_smart_post_block_meta_data_query() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['sp_smart_post_block_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/views/notices/offer-banner.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:shapedplugin_dismiss_offer_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_offer_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/views/notices/review.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smart-post-show-never-show-review-notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_review_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/class-smart-post-show-import-export.php:118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-smart-post-show-import-export.php
+++ b/includes/class-smart-post-show-import-export.php
@@ -118 +118 @@
+// FIX: esc_html( $export )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $export, JSON_PRETTY_PRINT );
```

---

```
======================================
Round Summary

Target:          post-carousel
Version:         4.0.5
Finding:         broken_access_control via unauth-ajax:sp_handle_post_id
Status:          authz_review
Candidates:      7  FalsePositives(x-verified): 1
Root Cause:      sp_handle_post_id -> sp_handle_post_id_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
