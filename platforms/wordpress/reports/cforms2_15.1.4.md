# Vulnerability Scan Report — `cforms2` v15.1.4

- Generated: 2026-07-29 01:30:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `74691de027970248d4b08a6832dd601bbb0b31d7a77facc725e9a1e08e0ec72a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 3 |

## Findings (candidates / confirmed)

### 🟡 XSS — `cforms-options.php:470` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cforms-options.php
+++ b/cforms-options.php
@@ -470 +470 @@
+// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 echo $out;
```

### 🟡 XSS — `lib_render.php:94` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib_render.php
+++ b/lib_render.php
@@ -94 +94 @@
+// FIX: esc_html( $displayMaxSize )   /* or esc_attr / wp_kses_post depending on context */
 echo ("<pre>Maximum size allowed:" . $displayMaxSize . "; size of your message:" . number_format((float) $msgSize, 2, '.', '') . "M</pre>");
```

### 🔵 SQLI — `cforms-corrupted.php:65` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cforms-corrupted.php
+++ b/cforms-corrupted.php
@@ -65 +65 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $c )   /* never interpolate raw */
     $c = str_replace('&', '&amp;', $wpdb->get_var("SELECT option_value FROM {$wpdb->options} WHERE option_name='cforms_settings'"));
```

### 🔵 XSS — `cforms-corrupted.php:82` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cforms-corrupted.php
+++ b/cforms-corrupted.php
@@ -82 +82 @@
+                // FIX: esc_html( $c )   /* or esc_attr / wp_kses_post depending on context */
                 <td><textarea rows="16" cols="10" name="currentsettings" id="currentsettings"><?php echo $c; ?></textarea></td>
```

### 🔵 XSS — `lib_functions.php:47` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib_functions.php
+++ b/lib_functions.php
@@ -47 +47 @@
+        // FIX: esc_html( $fields[$type] )   /* or esc_attr / wp_kses_post depending on context */
         echo $fields[$type]->render_settings();
```

---

```
======================================
Round Summary

Target:          cforms2
Version:         15.1.4
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      echo $out;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
