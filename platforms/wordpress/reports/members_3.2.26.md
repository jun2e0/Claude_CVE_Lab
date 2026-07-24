# Vulnerability Scan Report — `members` v3.2.26

- Generated: 2026-07-24 17:22:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0f21bba9e3a4b5df89680c7e5160e9dd7c5b87a0b48ca9023b43178acd490f14`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🔵 LFI — `admin/class-role-import.php:97` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-role-import.php
+++ b/admin/class-role-import.php
@@ -97 +97 @@
+		// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 		$json = file_get_contents( $_FILES['members_import_file']['tmp_name'] );
```

### 🔵 OPEN_REDIRECT — `inc/functions-shortcodes.php:356` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/functions-shortcodes.php
+++ b/inc/functions-shortcodes.php
@@ -356 +356 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
         wp_redirect($redirect_to);
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-notifications.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:members_notification_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-review-prompt.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:members_dismiss_review_prompt`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_review_prompt() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          members
Version:         3.2.26
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $json = file_get_contents( $_FILES['members_import_file']['tmp_name'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
