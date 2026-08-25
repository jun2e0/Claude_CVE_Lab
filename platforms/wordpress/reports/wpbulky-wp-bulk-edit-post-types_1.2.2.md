# Vulnerability Scan Report — `wpbulky-wp-bulk-edit-post-types` v1.2.2

- Generated: 2026-08-25 01:29:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9b5aa1ccba64c32e3d5b0c32c05214692eb904c5c3f274d5da517b0a01dd16bb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 7 |
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `admin/ajax.php:379` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/ajax.php
+++ b/admin/ajax.php
@@ -379 +379 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( "vi_wpbulky_{$this->post_type}_meta_fields", $meta_fields );
```

### 🔵 OPTIONS_WRITE — `core/vi-settings.php:326` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/vi-settings.php
+++ b/core/vi-settings.php
@@ -326 +326 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( "{$this->slug}_params_setting", $data );
```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/ajax.php:134` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler add_new_post is [ANY-LOGGED-IN? | HIGH] with guard=vi_wpbulky_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/ajax.php:241` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler save_posts is [ANY-LOGGED-IN? | HIGH] with guard=vi_wpbulky_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/ajax.php:384` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler auto_save_revision is [ANY-LOGGED-IN? | HIGH] with guard=vi_wpbulky_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/ajax.php:420` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler revert_history_single_post is [ANY-LOGGED-IN? | HIGH] with guard=vi_wpbulky_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/ajax.php:439` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler revert_history_all_posts is [ANY-LOGGED-IN? | HIGH] with guard=vi_wpbulky_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/ajax.php:449` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler revert_history_post_attribute is [ANY-LOGGED-IN? | HIGH] with guard=vi_wpbulky_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/ajax.php:478` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler duplicate_post is [ANY-LOGGED-IN? | HIGH] with guard=vi_wpbulky_nonce and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wpbulky-wp-bulk-edit-post-types
Version:         1.2.2
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      update_option( "vi_wpbulky_{$this->post_type}_meta_fields", $meta_fields );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
