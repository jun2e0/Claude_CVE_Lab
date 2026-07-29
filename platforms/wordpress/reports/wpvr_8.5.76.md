# Vulnerability Scan Report — `wpvr` v8.5.76

- Generated: 2026-07-29 04:33:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bd1081fbe1d4cbea7ca8edcbac39ce766d68665e1121bb3a0e869fc37caed2fa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 4 |

## Cross-verified false positives

### ⚫ SSRF — `admin/classes/class-wpvr-ajax.php:855` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-wpvr-ajax.php
+++ b/admin/classes/class-wpvr-ajax.php
@@ -855 +855 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($api_url, array(
```

### ⚫ FILE_UPLOAD — `admin/classes/class-wpvr-ajax.php:486` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-wpvr-ajax.php
+++ b/admin/classes/class-wpvr-ajax.php
@@ -486 +486 @@
+          // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
           $movefile = wp_handle_upload( $file, $upload_overrides );
```

### ⚫ FILE_UPLOAD — `admin/classes/class-wpvr-ajax.php:1095` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-wpvr-ajax.php
+++ b/admin/classes/class-wpvr-ajax.php
@@ -1095 +1095 @@
+    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
     $upload = wp_handle_upload( $_FILES['image'], array( 'test_form' => false ) );
```

### ⚫ FILE_UPLOAD — `admin/classes/class-wpvr-ajax.php:1109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_insert_attachment, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-wpvr-ajax.php
+++ b/admin/classes/class-wpvr-ajax.php
@@ -1109 +1109 @@
+    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
     $attach_id = wp_insert_attachment( $attachment, $upload['file'] );
```

---

```
======================================
Round Summary

Target:          wpvr
Version:         8.5.76
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 4
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
