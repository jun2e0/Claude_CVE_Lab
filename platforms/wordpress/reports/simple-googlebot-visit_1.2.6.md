# Vulnerability Scan Report — `simple-googlebot-visit` v1.2.6

- Generated: 2026-09-07 14:29:07Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7c756ed3bc82032ff22afe7c851c503d15f654f8f658160619399ee1d9ceab48`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 4 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `includes/class-simple-googlebot-visit-admin.php:128` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-simple-googlebot-visit-admin.php
+++ b/includes/class-simple-googlebot-visit-admin.php
@@ -128 +128 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option($this->db_term . '_active_pages', $_POST['active_pages'] == 'true' ? 'true' : 'false');
```

### 🔵 OPTIONS_WRITE — `includes/class-simple-googlebot-visit-admin.php:129` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-simple-googlebot-visit-admin.php
+++ b/includes/class-simple-googlebot-visit-admin.php
@@ -129 +129 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option($this->db_term . '_active_entries', $_POST['active_entries'] == 'true' ? 'true' : 'false');
```

### 🔵 OPTIONS_WRITE — `includes/class-simple-googlebot-visit-admin.php:130` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-simple-googlebot-visit-admin.php
+++ b/includes/class-simple-googlebot-visit-admin.php
@@ -130 +130 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option($this->db_term . '_active_products', $_POST['active_products'] == 'true' ? 'true' : 'false');
```

### 🔵 OPTIONS_WRITE — `includes/class-simple-googlebot-visit-admin.php:131` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-simple-googlebot-visit-admin.php
+++ b/includes/class-simple-googlebot-visit-admin.php
@@ -131 +131 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option($this->db_term . '_active_custom_types', $_POST['active_custom_types']);
```

---

```
======================================
Round Summary

Target:          simple-googlebot-visit
Version:         1.2.6
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      update_option($this->db_term . '_active_pages', $_POST['active_pages'] == 'true'
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
