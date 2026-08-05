# Vulnerability Scan Report — `spotify-play-button-for-wordpress` v2.13

- Generated: 2026-08-05 10:21:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `18571ff2d2048057b839ab321490c0078bcc79314a0b35e205372b5ca69959e6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 3 |

## Findings (candidates / confirmed)

### 🟢 XSS — `sptify-play-button-for-wordpress.php:63` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/sptify-play-button-for-wordpress.php
+++ b/sptify-play-button-for-wordpress.php
@@ -63 +63 @@
+// FIX: esc_html( $spotifyplaybutton_size )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" style="width:200px;" name="spotifyplaybutton_size" id="spotifyplaybutton_size" value="<?php if (isset($spotifyplaybutton_size) && $spotifyplaybutton_size != '') { print($spotifyplaybutton_size); } else { print('0'); } ?>"/>
```

### 🟢 XSS — `sptify-play-button-for-wordpress.php:71` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sptify-play-button-for-wordpress.php
+++ b/sptify-play-button-for-wordpress.php
@@ -71 +71 @@
+// FIX: esc_html( $spotifyplaybutton_sizetype )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php if ($spotifyplaybutton_sizetype == 'big') { echo 'selected="selected"'; } ?> value="big">Big</option>
```

### 🟢 XSS — `sptify-play-button-for-wordpress.php:81` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sptify-play-button-for-wordpress.php
+++ b/sptify-play-button-for-wordpress.php
@@ -81 +81 @@
+// FIX: esc_html( $spotifyplaybutton_link )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php if ($spotifyplaybutton_link == 'yes') { echo 'selected="selected"'; } ?> value="">Yes</option>
```

### 🔵 OPTIONS_WRITE — `sptify-play-button-for-wordpress.php:45` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/sptify-play-button-for-wordpress.php
+++ b/sptify-play-button-for-wordpress.php
@@ -45 +45 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('spotifyplaybutton_size', intval( $_POST['spotifyplaybutton_size'] ) );
```

### 🔵 OPTIONS_WRITE — `sptify-play-button-for-wordpress.php:46` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/sptify-play-button-for-wordpress.php
+++ b/sptify-play-button-for-wordpress.php
@@ -46 +46 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('spotifyplaybutton_sizetype', sanitize_text_field( $_POST['spotifyplaybutton_sizetype'] ) );
```

### 🔵 OPTIONS_WRITE — `sptify-play-button-for-wordpress.php:47` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/sptify-play-button-for-wordpress.php
+++ b/sptify-play-button-for-wordpress.php
@@ -47 +47 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('spotifyplaybutton_link', sanitize_text_field( $_POST['spotifyplaybutton_link'] ) );
```

---

```
======================================
Round Summary

Target:          spotify-play-button-for-wordpress
Version:         2.13
Finding:         xss via print
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      <input type="text" style="width:200px;" name="spotifyplaybutton_size" id="spotif
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
