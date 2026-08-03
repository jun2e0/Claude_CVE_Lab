# Vulnerability Scan Report — `wp-image-zoooom` v1.62

- Generated: 2026-08-03 03:03:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `321ec3d27a1242de26f61227e0aba1efb01d4b2ae9a8dd1e62d3be912affe731`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `includes/admin-side.php:147` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin-side.php
+++ b/includes/admin-side.php
@@ -147 +147 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				if ( update_option( $options_current, $values_post_sanitized ) ) {
```

### 🔵 LFI — `includes/admin-side.php:163` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 3 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin-side.php
+++ b/includes/admin-side.php
@@ -163 +163 @@
+		// FIX: use an allowlist; validate_file($tab_current) and restrict to a known base dir
 		include_once 'template-' . $tab_current . '.php';
```

### 🔵 OPTIONS_WRITE — `includes/frm/warnings.php:115` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/frm/warnings.php
+++ b/includes/frm/warnings.php
@@ -115 +115 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( $option, 1 );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/frm/warnings.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sk_dismiss_warning`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax notice_dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-image-zoooom
Version:         1.62
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      if ( update_option( $options_current, $values_post_sanitized ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
