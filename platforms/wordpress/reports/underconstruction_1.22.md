# Vulnerability Scan Report — `underconstruction` v1.22

- Generated: 2026-08-02 07:54:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7b5246f8e8944328acabc93725906d650804b42534d346c38887d6c09146de6e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 3 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `ucOptions.php:60` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/ucOptions.php
+++ b/ucOptions.php
@@ -60 +60 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('underConstructionHTML', wp_kses_post($_POST['ucHTML']));
```

### 🔵 OPTIONS_WRITE — `ucOptions.php:100` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/ucOptions.php
+++ b/ucOptions.php
@@ -100 +100 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('underConstructionRedirectURL', sanitize_url($_POST['url']));
```

### 🔵 OPTIONS_WRITE — `ucOptions.php:154` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/ucOptions.php
+++ b/ucOptions.php
@@ -154 +154 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option('underConstructionRequiredRole', sanitize_text_field($_POST['required_role']));
```

---

```
======================================
Round Summary

Target:          underconstruction
Version:         1.22
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      update_option('underConstructionHTML', wp_kses_post($_POST['ucHTML']));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
