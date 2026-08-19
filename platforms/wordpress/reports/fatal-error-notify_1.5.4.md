# Vulnerability Scan Report — `fatal-error-notify` v1.5.4

- Generated: 2026-08-19 11:59:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1fe58f906afe441b1634ace86af26dd612df63218190b192aa82256f5ffe2e11`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `includes/admin/class-admin.php:90` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin.php
+++ b/includes/admin/class-admin.php
@@ -90 +90 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'vgp_fen_settings', $settings );
```

### 🟢 XSS — `includes/admin/class-admin.php:207` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin.php
+++ b/includes/admin/class-admin.php
@@ -207 +207 @@
+// FIX: esc_html( $level_id )   /* or esc_attr / wp_kses_post depending on context */
 <input type="checkbox" name="fen_settings[levels][<?php echo $level_id; ?>]" id="level_<?php echo $level_string; ?>" value="1" <?php checked( $settings['levels'][ $level_id ] ); ?> />
```

### 🟢 OPTIONS_WRITE — `includes/class-cli-command.php:76` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $assoc_args); second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-cli-command.php
+++ b/includes/class-cli-command.php
@@ -76 +76 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'vgp_fen_settings', $options );
```

### 🔵 OPTIONS_WRITE — `includes/admin/class-admin.php:119` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin.php
+++ b/includes/admin/class-admin.php
@@ -119 +119 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'vgp_fen_settings', map_deep( wp_unslash( $_POST['fen_settings'] ), 'sanitize_text_field' ) );
```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/class-admin.php:119` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=vgp_fen_settings, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-cli-command.php:54` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          fatal-error-notify
Version:         1.5.4
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      update_option( 'vgp_fen_settings', $settings );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
