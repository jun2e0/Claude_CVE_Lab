# Vulnerability Scan Report — `compressx` v0.9.38

- Generated: 2026-07-24 08:34:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bec46a62973524558c42e88ab76e6c1982bd85c7a32c28bdbaac69c1f22a20f3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 27 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-compressx.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_dissmiss_conflict_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dissmiss_conflict_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display/class-compressx-cdn.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_save_cdn`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_cdn() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display/class-compressx-custom-bulk-action.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_add_include_folders`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax add_include_folders() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display/class-compressx-custom-bulk-action.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_remove_include_folders`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax remove_include_folders() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display/class-compressx-custom-bulk-action.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_start_scan_custom_images`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax start_scan_custom_images() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display/class-compressx-dashboard.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_set_general_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax set_general_setting() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display/class-compressx-dashboard.php:9` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_save_others_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_others_setting() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display/class-compressx-dashboard.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_save_size_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_size_setting() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display/class-compressx-dashboard.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_add_exclude_folders`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax add_exclude_folders() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display/class-compressx-dashboard.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_remove_exclude_folders`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax remove_exclude_folders() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display/class-compressx-dashboard.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_delete_files`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax delete_files() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display/class-compressx-dashboard.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_hide_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax compressx_hide_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display/class-compressx-dashboard.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_rating_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax compressx_rating_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display_v2/class-compressx-cdn-display.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_save_cdn`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_cdn() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display_v2/class-compressx-custom-bulk-action-v2.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_add_include_folders`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax add_include_folders() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display_v2/class-compressx-custom-bulk-action-v2.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_remove_include_folders`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax remove_include_folders() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display_v2/class-compressx-custom-bulk-action-v2.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_start_scan_custom_images`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax start_scan_custom_images() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display_v2/class-compressx-image-optimization-display.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_save_image_optimization_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax set_setting() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display_v2/class-compressx-image-optimization-display.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_rating_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax compressx_rating_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display_v2/class-compressx-image-optimization-display.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_hide_big_update_v2`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax hide_big_update() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display_v2/class-compressx-media-replace-display.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_save_media_replace_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display_v2/class-compressx-media-replace-display.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_replace_media`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax replace_media() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display_v2/class-compressx-settings-display.php:9` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_add_exclude_folders`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax add_exclude_folders() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display_v2/class-compressx-settings-display.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_remove_exclude_folders`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax remove_exclude_folders() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display_v2/class-compressx-settings-display.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_v2_save_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display_v2/class-compressx-settings-display.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_delete_files`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax delete_files() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/display_v2/class-compressx-system-info-display.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:compressx_create_debug_package`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax create_debug_package() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `includes/display_v2/class-compressx-media-replace-display.php:735` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/display_v2/class-compressx-media-replace-display.php
+++ b/includes/display_v2/class-compressx-media-replace-display.php
@@ -735 +735 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $uploaded = wp_handle_upload($file, $overrides);
```

---

```
======================================
Round Summary

Target:          compressx
Version:         0.9.38
Finding:         broken_access_control via authed-ajax:compressx_dissmiss_conflict_notice
Status:          authz_review
Candidates:      27  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_compressx_dissmiss_conflict_notice -> dissmiss_conflict_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
