# Vulnerability Scan Report — `wpvivid-backup-mainwp` v0.9.41

- Generated: 2026-07-27 00:51:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f6b446dca33701be12a3e2ad18fd4a05f7ad33053f3d28eb2d1086de0f9b4e19`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 10 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/wpvivid-backup-mainwp-capabilitypage.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mwp_wpvivid_sync_menu_capability`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sync_menu_capability() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/wpvivid-backup-mainwp-capabilitypage.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mwp_wpvivid_save_menu_capability_addon`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_menu_capability_addon() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/wpvivid-backup-mainwp-remotepage.php:793` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mwp_wpvivid_sync_global_remote_addon`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sync_global_remote_addon() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/wpvivid-backup-mainwp-schedulepage.php:1240` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mwp_wpvivid_sync_schedule`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sync_schedule() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/wpvivid-backup-mainwp-schedulepage.php:1241` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mwp_wpvivid_set_schedule`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax set_schedule() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/wpvivid-backup-mainwp-settingpage.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mwp_wpvivid_set_general_setting_addon`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax set_general_setting_addon() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/wpvivid-backup-mainwp-settingpage.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mwp_wpvivid_set_general_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax set_general_setting() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/wpvivid-backup-mainwp-settingpage.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mwp_wpvivid_sync_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sync_setting() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/wpvivid-backup-mainwp-white-label.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mwp_wpvivid_sync_white_label`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sync_white_label() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/wpvivid-backup-mainwp-white-label.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mwp_wpvivid_set_white_label_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax set_white_label_setting() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/wpvivid-backup-mainwp-loginpage.php:93` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/wpvivid-backup-mainwp-loginpage.php
+++ b/admin/wpvivid-backup-mainwp-loginpage.php
@@ -93 +93 @@
+                // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<div class="notice notice-error inline is-dismissible" style="margin: 0; padding-top: 10px; margin-left: 10px !important;"><p>'.esc_html($error).'</p></div>';
```

### ⚫ XSS — `wpvivid-backup-mainwp-setting.php:114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpvivid-backup-mainwp-setting.php
+++ b/wpvivid-backup-mainwp-setting.php
@@ -114 +114 @@
+        // FIX: esc_html( $website )   /* or esc_attr / wp_kses_post depending on context */
         <form method="POST" action="<?php echo esc_attr(Mainwp_WPvivid_Extension_Setting::mwp_wpvivid_get_getdata_authed( $website, ( null === $location || '' === $location ) ? 'index.php' : $location )); ?>" id="redirectForm"></form>
```

### ⚫ XSS — `wpvivid-backup-mainwp-subpage.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpvivid-backup-mainwp-subpage.php
+++ b/wpvivid-backup-mainwp-subpage.php
@@ -106 +106 @@
+                    // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                     var location = "admin.php?page=SiteOpen&newWindow=yes&websiteid=<?php echo esc_attr($_GET['id']); ?>&location=<?php echo esc_attr(base64_encode($location)); ?>&_opennonce=<?php echo esc_attr(wp_create_nonce( 'mainwp-admin-nonce' )); ?>";
```

### ⚫ XSS — `wpvivid-backup-mainwp-subpage.php:145` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpvivid-backup-mainwp-subpage.php
+++ b/wpvivid-backup-mainwp-subpage.php
@@ -145 +145 @@
+                        // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                         <div style="float: left;"><input class="ui green mini button" type="button" value="Save" onclick="mwp_wpvivid_save_override(<?php echo esc_js(sanitize_key($_GET['id'])); ?>)" /></div>
```

---

```
======================================
Round Summary

Target:          wpvivid-backup-mainwp
Version:         0.9.41
Finding:         broken_access_control via authed-ajax:mwp_wpvivid_sync_menu_capability
Status:          authz_review
Candidates:      10  FalsePositives(x-verified): 4
Root Cause:      wp_ajax_mwp_wpvivid_sync_menu_capability -> sync_menu_capability()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
