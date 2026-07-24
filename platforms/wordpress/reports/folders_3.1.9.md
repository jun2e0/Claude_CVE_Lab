# Vulnerability Scan Report — `folders` v3.1.9

- Generated: 2026-07-24 13:27:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f8122c47365858099c14448eb0c24676676c1da136743ecfd52ee51a6278bb10`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 7 |
| ⚪ needs_review | 10 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### ⚪ SQLI — `includes/folders.class.php:779` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/folders.class.php
+++ b/includes/folders.class.php
@@ -779 +779 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $folders )   /* never interpolate raw */
         $folders = $wpdb->get_results($query);
```

### ⚪ SQLI — `includes/folders.class.php:1063` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/folders.class.php
+++ b/includes/folders.class.php
@@ -1063 +1063 @@
+                                // FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
                                 $result = $wpdb->get_var($query);
```

### ⚪ SQLI — `includes/folders.class.php:1996` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/folders.class.php
+++ b/includes/folders.class.php
@@ -1996 +1996 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $tlrcds )   /* never interpolate raw */
             $tlrcds = $wpdb->get_var($query);
```

### ⚪ SQLI — `includes/folders.class.php:4664` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/folders.class.php
+++ b/includes/folders.class.php
@@ -4664 +4664 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
                 $results = $wpdb->get_results($query);
```

### ⚪ SQLI — `includes/folders.class.php:4685` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/folders.class.php
+++ b/includes/folders.class.php
@@ -4685 +4685 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
             $results = $wpdb->get_results($query);
```

### ⚪ SQLI — `includes/folders.class.php:4698` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/folders.class.php
+++ b/includes/folders.class.php
@@ -4698 +4698 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
             $results = $wpdb->get_results($query);
```

### ⚪ SQLI — `includes/folders.class.php:4710` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/folders.class.php
+++ b/includes/folders.class.php
@@ -4710 +4710 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
             $results = $wpdb->get_results($query);
```

### ⚪ SQLI — `includes/folders.class.php:4722` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/folders.class.php
+++ b/includes/folders.class.php
@@ -4722 +4722 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
             $results = $wpdb->get_results($query);
```

### ⚪ SQLI — `includes/folders.class.php:4810` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/folders.class.php
+++ b/includes/folders.class.php
@@ -4810 +4810 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $item_count )   /* never interpolate raw */
                 $item_count = $wpdb->get_var($query);
```

### ⚪ SQLI — `includes/folders.class.php:4844` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/folders.class.php
+++ b/includes/folders.class.php
@@ -4844 +4844 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
             $results = $wpdb->get_results($query);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-email-signup.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:folder_update_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/folders.class.php:147` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcp_update_folders_uninstall_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_folders_uninstall_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/folders.class.php:220` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:folder_update_popup_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax folder_update_popup_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/folders.class.php:222` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:premio_hide_child_popup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax premio_hide_child_popup() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/folders.class.php:224` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcp_update_folders_import_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_folders_import_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/media.replace.php:211` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:premio_folder_update_wp_config`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_wp_config() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/plugins.class.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcp_remove_plugin_folders_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax remove_plugin_folders_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `includes/media.replace.php:1315` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/media.replace.php
+++ b/includes/media.replace.php
@@ -1315 +1315 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $status = move_uploaded_file($new_file, $this->new_file_path);
```

### ⚫ XSS — `templates/admin/email-signup.php:386` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin/email-signup.php
+++ b/templates/admin/email-signup.php
@@ -386 +386 @@
+                // FIX: esc_html( $email )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="email" value="<?php echo esc_attr($email) ?>" name="folder_update_email" id="folder_update_email" autocomplete="off" placeholder="<?php esc_html_e('Your Email Address', 'folders') ?>" required>
```

### ⚫ XSS — `templates/admin/update.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin/update.php
+++ b/templates/admin/update.php
@@ -40 +40 @@
+                // FIX: esc_html( $email )   /* or esc_attr / wp_kses_post depending on context */
                 <input id="folder_update_status" autocomplete="off" value="<?php echo esc_attr($email) ?>" placeholder="Email address">
```

---

```
======================================
Round Summary

Target:          folders
Version:         3.1.9
Finding:         sqli via wpdb->get_results
Status:          needs_review
Candidates:      17  FalsePositives(x-verified): 3
Root Cause:      $folders = $wpdb->get_results($query);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
