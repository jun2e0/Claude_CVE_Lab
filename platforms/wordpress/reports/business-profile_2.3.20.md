# Vulnerability Scan Report — `business-profile` v2.3.20

- Generated: 2026-07-23 04:14:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `55fec4ff5b6be221ed242a3bb1859452b4ea026567c2b3a15ebd295d394228b4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `includes/class-admin-custom-fields.php:207` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin-custom-fields.php
+++ b/includes/class-admin-custom-fields.php
@@ -207 +207 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					$uploaded_file = wp_handle_upload( $_FILES[ $input_name ], array( 'test_form' => false ) );
```

### 🔵 RCE — `includes/class-custom-post-types.php:1041` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-custom-post-types.php
+++ b/includes/class-custom-post-types.php
@@ -1041 +1041 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $new ) + allowlist
 				$new = call_user_func( $sanitizer, wp_unslash( $_POST[ $key ] ) ); // Input var okay.
```

### 🔵 RCE — `includes/class-custom-post-types.php:1124` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-custom-post-types.php
+++ b/includes/class-custom-post-types.php
@@ -1124 +1124 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 				else { $value = call_user_func( $sanitizer, wp_unslash( $_POST[ $key ] ) ); } // Input var okay.
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-review-ask.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bpfwp_hide_review_ask`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hide_review_ask() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `includes/class-custom-post-types.php:1064` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-custom-post-types.php
+++ b/includes/class-custom-post-types.php
@@ -1064 +1064 @@
+						// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 						$uploaded_file = wp_handle_upload( $_FILES[ $input_name ], array( 'test_form' => false ) );
```

---

```
======================================
Round Summary

Target:          business-profile
Version:         2.3.20
Finding:         file_upload via wp_handle_upload
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      $uploaded_file = wp_handle_upload( $_FILES[ $input_name ], array( 'test_form' =>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
