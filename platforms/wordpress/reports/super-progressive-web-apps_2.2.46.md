# Vulnerability Scan Report — `super-progressive-web-apps` v2.2.46

- Generated: 2026-07-24 08:33:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9838d2ecd6475866892ca9c34fb8c3137d027c520e2269c26bf2e8ef9f9bb85a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `addons/apple-touch-icons.php:440` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/addons/apple-touch-icons.php
+++ b/addons/apple-touch-icons.php
@@ -440 +440 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $moveFile = move_uploaded_file($_FILES['file']['tmp_name'], $zipFileName);
```

### ⚫ OPEN_REDIRECT — `admin/admin-ui-render-addons.php:721` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/admin-ui-render-addons.php
+++ b/admin/admin-ui-render-addons.php
@@ -721 +721 @@
+	// FIX: wp_safe_redirect( wp_validate_redirect( $addon_name, home_url() ) )
 	wp_redirect( admin_url( 'admin.php?page=superpwa-addons&activated=1&addon=' . sanitize_title($addon_name )) );
```

### ⚫ OPEN_REDIRECT — `admin/admin-ui-render-addons.php:769` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/admin-ui-render-addons.php
+++ b/admin/admin-ui-render-addons.php
@@ -769 +769 @@
+	// FIX: wp_safe_redirect( wp_validate_redirect( $addon_name, home_url() ) )
 	wp_redirect( admin_url( 'admin.php?page=superpwa-addons&deactivated=1&addon=' . sanitize_title($addon_name )) );
```

---

```
======================================
Round Summary

Target:          super-progressive-web-apps
Version:         2.2.46
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
