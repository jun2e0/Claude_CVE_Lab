# Vulnerability Report — `tour-booking-manager` v2.1.9

- Generated: 2026-07-26
- Platform: wordpress
- Round: R56

## Confirmed Findings

### 🔴 CWE-862 Missing Authorization — Itinerary AJAX Handlers (Incomplete Fix of CVE-2026-39565)

| Field | Value |
|---|---|
| **Severity** | Medium (CVSS 4.3) |
| **CVSS** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` |
| **CWE** | CWE-862 |
| **Access** | Contributor+ (any wp-admin user) |
| **File** | `admin/settings/tour/TTBM_Settings_itinery_builder.php` |
| **Handlers** | `ttbm_daywise_data_save` (:20), `ttbm_daywise_data_update` (:22), `ttbm_daywise_delete_item` (:24), `ttbm_sort_daywise` (:26) |
| **Dynamic** | Confirmed (wp eval-file as Contributor user 4 on admin post 24) |
| **Prior CVE** | CVE-2026-39565 (same CWE, same auth level, <=2.1.7) |

**Description:**
Four itinerary (daywise) AJAX handlers verify `ttbm_admin_nonce` but never call `current_user_can('edit_post', $post_id)`. The nonce is leaked to all wp-admin users via `admin_enqueue_scripts` in `TTBM_Dependencies.php:88` without a capability guard. Any Contributor can create, modify, delete, or reorder itinerary entries on any tour post.

**Incomplete fix evidence:**
- Sibling file `TTBM_Settings_faq.php` has structurally identical FAQ handlers that DO check `current_user_can('edit_post', $post_id)` via a private method.
- `current_user_can` call count: v2.0.6 = 14, v2.1.9 = 81 (massive hardening pass that missed itinerary handlers).

**Suggested fix:**
```diff
--- a/admin/settings/tour/TTBM_Settings_itinery_builder.php
+++ b/admin/settings/tour/TTBM_Settings_itinery_builder.php
@@ save_daywise_data_settings()
     if (!isset($_POST['nonce']) || !wp_verify_nonce(sanitize_text_field(wp_unslash($_POST['nonce'])), 'ttbm_admin_nonce')) {
         wp_send_json_error('Invalid nonce!');
     }
     $post_id = isset($_POST['ttbm_daywise_postID']) ? sanitize_text_field(wp_unslash($_POST['ttbm_daywise_postID'])) : '';
+    if (!$post_id || !current_user_can('edit_post', (int) $post_id)) {
+        wp_send_json_error('Permission denied.');
+    }
```
Apply the same pattern to `daywise_data_update`, `daywise_delete_item`, and `sort_daywise`.

## False Positives (8 locations reviewed)

All other candidates in this plugin were manually reviewed and marked FP:
- Hotel display XSS candidates (3): GET params sanitized via esc_attr/gmdate
- Hotel booking price tampering: server-side pricing from DB
- Enquiry form injection: sanitized inputs, admin-only delete/reply
- Post duplication deserialization: DB-source meta, admin context
- Quick setup dismiss notice: housekeeping only, no sensitive action

## CVE Due-Diligence

- **CVE-2026-39565**: CWE-862, CVSS 4.3, <=2.1.7 -- **incomplete_fix** (FAQ handlers fixed, itinerary handlers missed)
- **CVE-2025-22737**: CWE-862, CVSS 5.3, <=1.8.5 -- unauth scope, different from this finding (Contributor+)
