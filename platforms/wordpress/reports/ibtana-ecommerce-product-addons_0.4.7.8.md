# Vulnerability Scan Report — `ibtana-ecommerce-product-addons` v0.4.7.8

- Generated: 2026-07-23 12:13:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8125dd4d460becd1bca4236b4c756b15b32a57a80e127f424079947de727da7d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 13 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `IEPA_Pointers/class-iepa-admin-pointers.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:iepa_update_product_tutorial_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax iepa_update_product_tutorial_status() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `IEPA_Pointers/class-iepa-admin-pointers.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:iepa_update_mega_menu_tutorial_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax iepa_update_mega_menu_tutorial_status() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/ibtana-mega-menu/inc/admin/class-iepa-mm-shortcodes.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ajaxregister`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_register() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['ajax-register-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/ibtana-mega-menu/inc/admin/menu_settings_class.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:iepammsavesettings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wp_save_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/ibtana-mega-menu/inc/admin/menu_settings_class.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:iepa_mm_save_menuitem_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_menuitem_settings_byajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/ibtana-mega-menu/inc/admin/menu_settings_class.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:iepammsavecustomsettings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wp_save_custom_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/ibtana-mega-menu/inc/admin/menu_settings_class.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:iepa_mm_save_menu_group_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_menu_group_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/ibtana-mega-menu/inc/admin/menu_settings_class.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:iepa_mm_edit_menu_group_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax edit_menu_group_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/ibtana-mega-menu/inc/admin/widget-manager_class.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:imma_selected_update_widget`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax imma_ajax_update_widget() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/ibtana-mega-menu/inc/admin/widget-manager_class.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:iepa_update_menu_item_columns`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax imma_ajax_update_menu_item_columns() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/ibtana-mega-menu/inc/admin/widget-manager_class.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:imma_reorder_widget_items`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax imma_ajax_reorder_items() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/ibtana-mega-menu/inc/admin/widget-manager_class.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:imma_delete_widget`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax imma_ajax_delete_widget_form() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/ibtana-mega-menu/inc/admin/widget-manager_class.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:iepa_mm_add_selected_widget_lists`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax iepa_mm_save_groupwise_widgetlists() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ibtana-ecommerce-product-addons
Version:         0.4.7.8
Finding:         broken_access_control via authed-ajax:iepa_update_product_tutorial_status
Status:          authz_review
Candidates:      13  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_iepa_update_product_tutorial_status -> iepa_update_product_tutorial_stat
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
