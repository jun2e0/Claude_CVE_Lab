# Vulnerability Scan Report — `hide-admin-menu` v1.1.2

- Generated: 2026-07-24 01:56:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `83541c32a6efd0a7777850099c9241abb647cf689e73d662c3e1fe06cfe63644`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `menu-list.php:100` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/menu-list.php
+++ b/menu-list.php
@@ -100 +100 @@
-        wp_redirect('?page='.$_GET['page'].'&message=save');    
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_GET['page'], home_url() ) )
+        wp_redirect('?page='.$_GET['page'].'&message=save');
```

### ⚫ OPEN_REDIRECT — `menu-list.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/menu-list.php
+++ b/menu-list.php
@@ -111 +111 @@
-      wp_redirect('?page='.$_GET['page'].'&message=default');    
+      // FIX: wp_safe_redirect( wp_validate_redirect( $_GET['page'], home_url() ) )
+      wp_redirect('?page='.$_GET['page'].'&message=default');
```

---

```
======================================
Round Summary

Target:          hide-admin-menu
Version:         1.1.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
