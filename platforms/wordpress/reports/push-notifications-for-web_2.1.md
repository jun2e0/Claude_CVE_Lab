# Vulnerability Scan Report — `push-notifications-for-web` v2.1

- Generated: 2026-07-30 00:41:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8aaee51c7f8d12cec381262debf47b90064b1c823d30cf1e64ab857405698857`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `inc/class.zpn.php:206` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class.zpn.php
+++ b/inc/class.zpn.php
@@ -206 +206 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $unique_check_id )   /* never interpolate raw */
 $unique_check_id = $wpdb->get_results("SELECT * FROM $table_name WHERE ( unique_id = '".$unique_id."' || token = '".$token."')", ARRAY_A); //phpcs:ignore
```

### 🟢 LFI — `inc/admin/class.zpn.admin.action.php:222` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/admin/class.zpn.admin.action.php
+++ b/inc/admin/class.zpn.admin.action.php
@@ -222 +222 @@
+// FIX: use an allowlist; validate_file($service_account) and restrict to a known base dir
 $service_account = json_decode(file_get_contents($file_path), true);
```

### 🔵 FILE_UPLOAD — `inc/admin/class.zpn.admin.action.php:438` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class.zpn.admin.action.php
+++ b/inc/admin/class.zpn.admin.action.php
@@ -438 +438 @@
+				        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				        $upload = wp_handle_upload($notification_jsonfile, ['test_form' => false]);
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class.zpn.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:notification_token`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler action__notification_token() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class.zpn.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:notification_token`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax action__notification_token() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `inc/admin/class.zpn.admin.action.php:622` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class.zpn.admin.action.php
+++ b/inc/admin/class.zpn.admin.action.php
@@ -622 +622 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($url, [
```

---

```
======================================
Round Summary

Target:          push-notifications-for-web
Version:         2.1
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      $unique_check_id = $wpdb->get_results("SELECT * FROM $table_name WHERE ( unique_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
