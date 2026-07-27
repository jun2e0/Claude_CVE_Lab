# Vulnerability Scan Report — `eroom-zoom-meetings-webinar` v1.7.1

- Generated: 2026-07-27 10:16:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cfccc2da6a8b4de1b4410b09636a6e35454a63633e0fe2b4ce7c4e3474e20c34`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 6 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟡 FILE_UPLOAD — `nuxy/helpers/file_upload.php:72` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/nuxy/helpers/file_upload.php
+++ b/nuxy/helpers/file_upload.php
@@ -72 +72 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $upload_file = wp_upload_bits( $filename, null, $file );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/migration/migration.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:stm_zoom_migration_action`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler stm_zoom_migration() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['stm_zoom_migration_ajax'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/migration/migration.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stm_zoom_migration_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax stm_zoom_migration() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/notice/NoticeBase.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eroom_notice_dismissed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `zoom-conference/StmZoomAdminNotices.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stm_zoom_ajax_add_feedback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax add_feedback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `zoom-conference/StmZoomPostTypes.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stm_zoom_sync_meetings_webinars`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax stm_zoom_sync_meetings_webinars() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `zoom-conference/StmZoomPostTypes.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stm_zoom_delete_from_api`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax stm_zoom_delete_from_api() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `zoom-conference/StmZoomPostTypes.php:55` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/zoom-conference/StmZoomPostTypes.php
+++ b/zoom-conference/StmZoomPostTypes.php
@@ -55 +55 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = file_get_contents( 'php://input' );
```

### ⚫ LFI — `nuxy/settings/settings.php:197` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/nuxy/settings/settings.php
+++ b/nuxy/settings/settings.php
@@ -197 +197 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `nuxy/settings/settings.php:288` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/nuxy/settings/settings.php
+++ b/nuxy/settings/settings.php
@@ -288 +288 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = json_decode( file_get_contents( 'php://input' ) );
```

### ⚫ LFI — `nuxy/helpers/file_upload.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/nuxy/helpers/file_upload.php
+++ b/nuxy/helpers/file_upload.php
@@ -71 +71 @@
+		// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 		$file        = ( isset( $_FILES['file']['tmp_name'] ) ) ? file_get_contents( sanitize_text_field( $_FILES['file']['tmp_name'] ) ) : '';
```

---

```
======================================
Round Summary

Target:          eroom-zoom-meetings-webinar
Version:         1.7.1
Finding:         file_upload via rt-wp-file-upload
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 4
Root Cause:      $upload_file = wp_upload_bits( $filename, null, $file );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
