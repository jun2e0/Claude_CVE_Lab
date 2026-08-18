# Vulnerability Scan Report — `squelch-tabs-and-accordions-shortcodes` v0.4.9

- Generated: 2026-08-18 02:25:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `db17e430e869b7767684e1581b4c67c415895733a0df3b1d4875bc5c5c3cb1fe`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 3 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `inc/admin.php:32` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -32 +32 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'squelch_taas_jquery_ui_theme',   $new_theme             );
```

### 🔵 OPTIONS_WRITE — `inc/admin.php:33` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -33 +33 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'squelch_taas_vanity_url',        $new_vanity_url        );
```

### 🔵 OPTIONS_WRITE — `inc/admin.php:34` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -34 +34 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'squelch_taas_disable_magic_url', $new_disable_magic_url );
```

---

```
======================================
Round Summary

Target:          squelch-tabs-and-accordions-shortcodes
Version:         0.4.9
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      update_option( 'squelch_taas_jquery_ui_theme',   $new_theme             );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
