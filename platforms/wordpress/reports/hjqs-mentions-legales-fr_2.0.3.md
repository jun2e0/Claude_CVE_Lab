# Vulnerability Scan Report — `hjqs-mentions-legales-fr` v2.0.3

- Generated: 2026-08-18 07:09:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `97d6d496d00e21c47356bc1a2cec0bb203476f4f0e3afffb2d644002d53f9a3c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `src/Controller/AdminController.php:80` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches delete_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Controller/AdminController.php
+++ b/src/Controller/AdminController.php
@@ -80 +80 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		$has_been_deleted = delete_option( "hjqs_" . $_REQUEST['form'] );
```

### 🔶 XSS — `templates/admin/components/field.php:41` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=option_key)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin/components/field.php:53` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=option_key)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin/components/field.php:79` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=option_key)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          hjqs-mentions-legales-fr
Version:         2.0.3
Finding:         options_write via delete_option
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $has_been_deleted = delete_option( "hjqs_" . $_REQUEST['form'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
