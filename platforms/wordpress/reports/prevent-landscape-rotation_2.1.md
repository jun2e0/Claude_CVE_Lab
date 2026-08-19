# Vulnerability Scan Report — `prevent-landscape-rotation` v2.1

- Generated: 2026-08-19 06:15:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bb7a21a40e2196f3379512bdb381000ea88898d4e7981127347427d725c7672a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `public/admin/adminpage.php:35` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/public/admin/adminpage.php
+++ b/public/admin/adminpage.php
@@ -35 +35 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option($apj_plr_message, $plr_message_show);
```

### 🔵 OPTIONS_WRITE — `public/admin/adminpage.php:36` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/public/admin/adminpage.php
+++ b/public/admin/adminpage.php
@@ -36 +36 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option($apj_plr_bg_clr_code, $plr_bg_clr);
```

### 🔵 OPTIONS_WRITE — `public/admin/adminpage.php:37` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/public/admin/adminpage.php
+++ b/public/admin/adminpage.php
@@ -37 +37 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option($apj_plr_txt_clr_code, $plr_txt_clr);
```

## Cross-verified false positives

### ⚫ XSS — `public/admin/adminpage.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/admin/adminpage.php
+++ b/public/admin/adminpage.php
@@ -63 +63 @@
+                            // FIX: esc_html( $apj_plr_message )   /* or esc_attr / wp_kses_post depending on context */
                             <textarea id="<?php echo $apj_plr_message; ?>" name="<?php echo $apj_plr_message; ?>" class="regular-text" rows="3" required><?php echo (empty($plr_message_show) ? esc_attr($apj_plr_default_message) : esc_attr($plr_message_show)); ?></textarea>
```

### ⚫ XSS — `public/admin/adminpage.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/admin/adminpage.php
+++ b/public/admin/adminpage.php
@@ -71 +71 @@
+                            // FIX: esc_html( $plr_bg_clr )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="text" value="<?php echo (empty($plr_bg_clr) ? 'rgba(216, 216, 216, 0.94)' : esc_attr($plr_bg_clr)); ?>" id="<?php echo $apj_plr_bg_clr_code; ?>" name="<?php echo $apj_plr_bg_clr_code; ?>" class="my-color-field" data-alpha-enabled="true" data-default-color="rgba(216, 216, 216, 0.94)" />
```

### ⚫ XSS — `public/admin/adminpage.php:77` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/admin/adminpage.php
+++ b/public/admin/adminpage.php
@@ -77 +77 @@
+                            // FIX: esc_html( $plr_txt_clr )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="text" value="<?php echo (empty($plr_txt_clr) ? '#000000' : esc_attr($plr_txt_clr)); ?>" id="<?php echo $apj_plr_txt_clr_code; ?>" name="<?php echo $apj_plr_txt_clr_code; ?>" class="my-color-field" data-default-color="#000000" />
```

---

```
======================================
Round Summary

Target:          prevent-landscape-rotation
Version:         2.1
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 3
Root Cause:      update_option($apj_plr_message, $plr_message_show);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
