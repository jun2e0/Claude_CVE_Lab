# Vulnerability Scan Report — `simple-301-redirects` v2.1.0

- Generated: 2026-07-31 12:59:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5bc447237b5f8461952d42433d0dd95bd02ee7ad38048ad4ec3126862f4e96bf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `includes/Admin/Ajax.php:28` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Ajax.php
+++ b/includes/Admin/Ajax.php
@@ -28 +28 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('301_redirects_wildcard', sanitize_text_field($_POST['toggle']));
```

### 🔵 OPTIONS_WRITE — `includes/Admin/WPDev/PluginUsageTracker.php:706` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/WPDev/PluginUsageTracker.php
+++ b/includes/Admin/WPDev/PluginUsageTracker.php
@@ -706 +706 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'wpins_deactivation_reason_' . $this->plugin_name, $values );
```

## Cross-verified false positives

### ⚫ LFI — `includes/Admin/Tools.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches fopen, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Tools.php
+++ b/includes/Admin/Tools.php
@@ -53 +53 @@
+                // FIX: use an allowlist; validate_file($fileContent) and restrict to a known base dir
                 $fileContent = fopen($file['tmp_name'], "r");
```

---

```
======================================
Round Summary

Target:          simple-301-redirects
Version:         2.1.0
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      update_option('301_redirects_wildcard', sanitize_text_field($_POST['toggle']));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
