# Vulnerability Scan Report — `adrotate` v5.19

- Generated: 2026-07-24 00:19:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e9fc6358b1c2612388b97c605968a93b7f741fb4a1db65b38451e7441d1d2ad9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `adrotate-admin-functions.php:575` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `scandir`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $asset_folder)]: taint reaches scandir

**Suggested fix (diff):**

```diff
--- a/adrotate-admin-functions.php
+++ b/adrotate-admin-functions.php
@@ -575 +575 @@
+// FIX: sanitize_file_name( basename( $asset_folder ) ) + base-dir containment check
 if(count(scandir($asset_folder.'/'.$asset)) == 2) { // Remove empty folder
```

### 🟢 PATH_TRAVERSAL — `adrotate-admin-functions.php:616` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $asset/$path)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/adrotate-admin-functions.php
+++ b/adrotate-admin-functions.php
@@ -616 +616 @@
+// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 if(unlink($path)) {
```

### 🟢 OPEN_REDIRECT — `adrotate-admin-functions.php:727` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [interprocedural (param $args)]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/adrotate-admin-functions.php
+++ b/adrotate-admin-functions.php
@@ -727 +727 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect, home_url() ) )
 wp_redirect($redirect);
```

### 🔵 FILE_UPLOAD — `adrotate-admin-manage.php:455` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/adrotate-admin-manage.php
+++ b/adrotate-admin-manage.php
@@ -455 +455 @@
+						// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 						if(!move_uploaded_file($_FILES['adrotate_image']['tmp_name'], $file_path.$file['filename'].'.'.$file['extension'])) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `adrotate.php:75` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:adrotate_click`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler adrotate_click_callback() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `adrotate.php:74` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adrotate_click`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax adrotate_click_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          adrotate
Version:         5.19
Finding:         path_traversal via scandir
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      if(count(scandir($asset_folder.'/'.$asset)) == 2) { // Remove empty folder
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
