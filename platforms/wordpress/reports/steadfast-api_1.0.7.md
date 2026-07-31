# Vulnerability Scan Report — `steadfast-api` v1.0.7

- Generated: 2026-07-31 16:02:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f07aade63200f78e4530602051194c37a1ce3eef1a227180a5756b9b7d6dd8b8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 3 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `includes/class-admin-menu.php:43` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin-menu.php
+++ b/includes/class-admin-menu.php
@@ -43 +43 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					$uploaded_image = wp_handle_upload( $_FILES['stdf_business_logo'], array( 'test_form' => false ) );
```

### 🔵 OPTIONS_WRITE — `includes/class-admin-menu.php:46` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin-menu.php
+++ b/includes/class-admin-menu.php
@@ -46 +46 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						update_option( 'stdf_business_logo', $uploaded_image['url'] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ajax.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stdf_delivery_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax check_delivery_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ajax.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:input_amount`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax input_custom_amount() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ajax.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:send_to_steadfast`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax send_to_steadfast() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          steadfast-api
Version:         1.0.7
Finding:         file_upload via wp_handle_upload
Status:          inconclusive_authgated
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $uploaded_image = wp_handle_upload( $_FILES['stdf_business_logo'], array( 'test_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
