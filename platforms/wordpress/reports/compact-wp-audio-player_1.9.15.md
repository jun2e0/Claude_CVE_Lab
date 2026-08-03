# Vulnerability Scan Report — `compact-wp-audio-player` v1.9.15

- Generated: 2026-08-03 03:26:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `99d03a86c301132193b2c4099554ff66b361f18c8e8e4386efb12653f29681bb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `sc_audio_player.php:176` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sc_audio_player.php
+++ b/sc_audio_player.php
@@ -176 +176 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <input name="sc_audio_disable_url_validation" type="checkbox"<?php if (get_option('sc_audio_disable_url_validation') != '') echo ' checked="checked"'; ?> value="1"/>
```

### 🟢 XSS — `sc_audio_player.php:186` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sc_audio_player.php
+++ b/sc_audio_player.php
@@ -186 +186 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <input name="sc_audio_disable_simultaneous_play" type="checkbox"<?php if (get_option('sc_audio_disable_simultaneous_play') != '') echo ' checked="checked"'; ?> value="1"/>
```

### 🔵 OPTIONS_WRITE — `sc_audio_player.php:155` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/sc_audio_player.php
+++ b/sc_audio_player.php
@@ -155 +155 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('sc_audio_disable_url_validation', isset($_POST["sc_audio_disable_url_validation"]) ? '1' : '');
```

### 🔵 OPTIONS_WRITE — `sc_audio_player.php:156` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/sc_audio_player.php
+++ b/sc_audio_player.php
@@ -156 +156 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('sc_audio_disable_simultaneous_play', isset($_POST["sc_audio_disable_simultaneous_play"]) ? '1' : '');
```

---

```
======================================
Round Summary

Target:          compact-wp-audio-player
Version:         1.9.15
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      <input name="sc_audio_disable_url_validation" type="checkbox"<?php if (get_optio
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
