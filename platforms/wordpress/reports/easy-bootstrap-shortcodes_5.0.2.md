# Vulnerability Scan Report — `easy-bootstrap-shortcodes` v5.0.2

- Generated: 2026-09-03 07:55:14Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `120d40025f0791c27c985f04594f8f9c3b0d967fa7d1c72cad72de90f17943e8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 3 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `osc_bootstrap_shortcode.php:232` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/osc_bootstrap_shortcode.php
+++ b/osc_bootstrap_shortcode.php
@@ -232 +232 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'EBS_CUSTOM_CSS', $custom_css );
```

### 🔵 OPTIONS_WRITE — `osc_bootstrap_shortcode.php:233` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/osc_bootstrap_shortcode.php
+++ b/osc_bootstrap_shortcode.php
@@ -233 +233 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'EBS_INCLUDE_FA', $fa_icon );
```

### 🔵 OPTIONS_WRITE — `osc_bootstrap_shortcode.php:234` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/osc_bootstrap_shortcode.php
+++ b/osc_bootstrap_shortcode.php
@@ -234 +234 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'EBS_SESSION_CLOSE', $session_close );
```

---

```
======================================
Round Summary

Target:          easy-bootstrap-shortcodes
Version:         5.0.2
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      update_option( 'EBS_CUSTOM_CSS', $custom_css );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
