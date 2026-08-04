# Vulnerability Scan Report — `typepad-emoji-for-tinymce` v1.5

- Generated: 2026-08-04 06:43:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1c08dd42fae8da7f5ddc68b8d73f96ead355397f4932525e57186c7dc6addcb0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `tpad-emoji.php:99` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/tpad-emoji.php
+++ b/tpad-emoji.php
@@ -99 +99 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('tpademoji_setting_opt', $tpademoji_setting_opt);
```

### 🟢 XSS — `tpad-emoji.php:120` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/tpad-emoji.php
+++ b/tpad-emoji.php
@@ -120 +120 @@
+// FIX: esc_html( $tpademoji_setting_opt['tpademoji_button_line'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="1" <?php if ($tpademoji_setting_opt['tpademoji_button_line'] == "1") {echo 'selected="selected"';} ?>><?php _e("1st row", "tpademoji") ?></option>
```

### 🔵 XSS — `tpad-emoji.php:112` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 3 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/tpad-emoji.php
+++ b/tpad-emoji.php
@@ -112 +112 @@
+	// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 	<form method="post" action="<?php echo($_SERVER['REQUEST_URI']);?>">
```

### 🔵 XSS — `tpad-emoji.php:150` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 3 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/tpad-emoji.php
+++ b/tpad-emoji.php
@@ -150 +150 @@
+	// FIX: esc_html( $_SERVER['HTTP_USER_AGENT'] )   /* or esc_attr / wp_kses_post depending on context */
 	<?php _e('Your browser:', 'shtb_adv_lang') ?> <?php echo $_SERVER['HTTP_USER_AGENT']; ?>
```

---

```
======================================
Round Summary

Target:          typepad-emoji-for-tinymce
Version:         1.5
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      update_option('tpademoji_setting_opt', $tpademoji_setting_opt);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
