# Vulnerability Scan Report — `footnotes-made-easy` v3.2.2

- Generated: 2026-08-20 01:48:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5277f2e3819f5923af1a28a1919a7b54a0aea8844c1ebe8cbbf8e84da7ab0c7b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `footnotes-made-easy.php:1535` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/footnotes-made-easy.php
+++ b/footnotes-made-easy.php
@@ -1535 +1535 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'fme_preserve_settings_on_uninstall', $preserve );
```

## Cross-verified false positives

### ⚫ XSS — `includes/settings.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -83 +83 @@
+                // FIX: esc_html( $_POST['fme_active_tab'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" name="fme_active_tab" id="fme-active-tab-input" value="<?php echo esc_attr( isset( $_POST['fme_active_tab'] ) ? sanitize_key( $_POST['fme_active_tab'] ) : 'display' ); ?>">
```

---

```
======================================
Round Summary

Target:          footnotes-made-easy
Version:         3.2.2
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      update_option( 'fme_preserve_settings_on_uninstall', $preserve );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
