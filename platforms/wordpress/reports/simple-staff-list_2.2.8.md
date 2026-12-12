# Vulnerability Scan Report — `simple-staff-list` v2.2.8

- Generated: 2026-12-12 11:21:08Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a46d7a42dbfdec915b8219e3ad54011eb5ba7653ab4c7742dcdb128f3d24c4d3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 6 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `admin/partials/simple-staff-list-options-display.php:24` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/partials/simple-staff-list-options-display.php
+++ b/admin/partials/simple-staff-list-options-display.php
@@ -24 +24 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( '_staff_listing_custom_slug', isset( $_POST['staff-listing-slug'] ) ? sanitize_text_field( $_POST['staff-listing-slug'] ) : '' );
```

### 🔵 OPTIONS_WRITE — `admin/partials/simple-staff-list-options-display.php:25` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/partials/simple-staff-list-options-display.php
+++ b/admin/partials/simple-staff-list-options-display.php
@@ -25 +25 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( '_staff_listing_custom_name_singular', isset( $_POST['staff-listing-name-singular'] ) ? sanitize_text_field( $_POST['staff-listing-name-singular'] ) : '' );
```

### 🔵 OPTIONS_WRITE — `admin/partials/simple-staff-list-options-display.php:26` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/partials/simple-staff-list-options-display.php
+++ b/admin/partials/simple-staff-list-options-display.php
@@ -26 +26 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( '_staff_listing_custom_name_plural', isset( $_POST['staff-listing-name-plural'] ) ? sanitize_text_field( $_POST['staff-listing-name-plural'] ) : '' );
```

### 🔵 OPTIONS_WRITE — `admin/partials/simple-staff-list-template-display.php:53` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/partials/simple-staff-list-template-display.php
+++ b/admin/partials/simple-staff-list-template-display.php
@@ -53 +53 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( '_staff_listing_custom_html', $posted_html );
```

### 🔵 OPTIONS_WRITE — `admin/partials/simple-staff-list-template-display.php:57` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/partials/simple-staff-list-template-display.php
+++ b/admin/partials/simple-staff-list-template-display.php
@@ -57 +57 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( '_staff_listing_custom_css', $_POST['staff-listing-css'] );
```

### 🔵 OPTIONS_WRITE — `admin/partials/simple-staff-list-template-display.php:67` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/partials/simple-staff-list-template-display.php
+++ b/admin/partials/simple-staff-list-template-display.php
@@ -67 +67 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( '_staff_listing_write_external_css', $_POST['write-external-css'] );
```

---

```
======================================
Round Summary

Target:          simple-staff-list
Version:         2.2.8
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      update_option( '_staff_listing_custom_slug', isset( $_POST['staff-listing-slug']
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
