# Vulnerability Scan Report — `peters-login-redirect` v3.0.9.0

- Generated: 2026-07-24 13:26:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3bf1e613a81636c9360d0df99671d4c35af9b5db826dfb739cd79bcd9fbf9e44`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 RCE — `src/core/src/Admin/SettingsPageApi.php:268` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/core/src/Admin/SettingsPageApi.php
+++ b/src/core/src/Admin/SettingsPageApi.php
@@ -268 +268 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitize_callable ) + allowlist
             call_user_func($sanitize_callable, $_POST[$option_name]),
```

## Cross-verified false positives

### ⚫ XSS — `src/core/src/Admin/views/include.view.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/core/src/Admin/views/include.view.php
+++ b/src/core/src/Admin/views/include.view.php
@@ -61 +61 @@
+                    // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                     <a class="loginwp-delete-prompt" href="<?php echo esc_url(RedirectWPList::delete_rule_url(absint($_GET['id']))); ?>"><?= esc_html__('Delete', 'peters-login-redirect') ?></a>
```

### ⚫ XSS — `src/core/src/Admin/views/include.view.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/core/src/Admin/views/include.view.php
+++ b/src/core/src/Admin/views/include.view.php
@@ -61 +61 @@
+                    // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                     <a class="loginwp-delete-prompt" href="<?php echo esc_url(RedirectWPList::delete_rule_url(absint($_GET['id']))); ?>"><?= esc_html__('Delete', 'peters-login-redirect') ?></a>
```

---

```
======================================
Round Summary

Target:          peters-login-redirect
Version:         3.0.9.0
Finding:         rce via call_user_func
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      call_user_func($sanitize_callable, $_POST[$option_name]),
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
