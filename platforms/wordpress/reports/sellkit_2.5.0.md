# Vulnerability Scan Report — `sellkit` v2.5.0

- Generated: 2026-07-24 04:48:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `87d7fc2b7ab62cd7a98cd36bc52eaceeeaf66b3eece2390f099fc3b1e8dc3004`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 12 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `includes/elementor/controls/file-uploader.php:153` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/elementor/controls/file-uploader.php
+++ b/includes/elementor/controls/file-uploader.php
@@ -153 +153 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$movefile = wp_handle_upload( $_FILES['file'],
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-custom-tables.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sellkit_funnel_delete_contact`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax delete_contact() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-custom-tables.php:52` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sellkit_funnel_save_contact_details`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_contact_details() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-global-checkout.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sellkit_global_checkout_toggle_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax change_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-notices.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sellkit_admin_notice_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-notices.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sellkit_admin_notice_maybe_later`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_maybe_later_rating_btn() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-posts.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sellkit_post_get`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax get_post() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-posts.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sellkit_post_remove`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax remove_post() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/elementor/controls/file-uploader.php:39` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sellkit_control_file_upload`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_file_upload() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/block-editor/blocks/smart-coupon/helper.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sellkit_block_check_smart_coupon`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler check_coupon() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['sellkit_smart_coupon_code'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/settings/class-settings.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sellkit_save_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/settings/class-settings.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sellkit_remove_content_box`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax remove_content_box() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/funnel/importer/ajax-handler.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sellkit_funnel_import_funnel`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax import_funnel() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          sellkit
Version:         2.5.0
Finding:         file_upload via wp_handle_upload
Status:          inconclusive_authgated
Candidates:      13  FalsePositives(x-verified): 0
Root Cause:      $movefile = wp_handle_upload( $_FILES['file'],
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
