# Vulnerability Scan Report — `delete-expired-transients` v2.0.7

- Generated: 2026-07-27 11:12:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `be58ed1b66d30ff7444aafccd3f0a0f7a9092cdd5fd5bb86cff245c3fa8d18d7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 4 |

## Findings (candidates / confirmed)

### 🔵 OPEN_REDIRECT — `includes/class.DelxtransNetwork.php:114` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class.DelxtransNetwork.php
+++ b/includes/class.DelxtransNetwork.php
@@ -114 +114 @@
+						// FIX: wp_safe_redirect( wp_validate_redirect( $action, home_url() ) )
 						wp_redirect(add_query_arg('message', $action, $sendback));
```

### 🔵 OPEN_REDIRECT — `includes/class.DelxtransNetwork.php:122` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class.DelxtransNetwork.php
+++ b/includes/class.DelxtransNetwork.php
@@ -122 +122 @@
+						// FIX: wp_safe_redirect( wp_validate_redirect( $action, home_url() ) )
 						wp_redirect(add_query_arg('message', $action, $sendback));
```

### 🔵 OPEN_REDIRECT — `includes/class.DelxtransNetwork.php:137` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class.DelxtransNetwork.php
+++ b/includes/class.DelxtransNetwork.php
@@ -137 +137 @@
+						// FIX: wp_safe_redirect( wp_validate_redirect( $action, home_url() ) )
 						wp_redirect(add_query_arg('message', $action, $sendback));
```

### 🔵 OPEN_REDIRECT — `includes/class.DelxtransNetwork.php:143` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class.DelxtransNetwork.php
+++ b/includes/class.DelxtransNetwork.php
@@ -143 +143 @@
+						// FIX: wp_safe_redirect( wp_validate_redirect( $action, home_url() ) )
 						wp_redirect(add_query_arg('message', $action, $sendback));
```

---

```
======================================
Round Summary

Target:          delete-expired-transients
Version:         2.0.7
Finding:         open_redirect via wp_redirect
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      wp_redirect(add_query_arg('message', $action, $sendback));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
