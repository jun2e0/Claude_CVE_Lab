# Vulnerability Scan Report — `docxpresso` v2.6

- Generated: 2026-08-14 04:46:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b2854ed16ebe1932995f3ac767dc06a41c3110924696bf0c10da977b4dcdc46b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🔵 inconclusive_authgated | 5 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `options.php:5` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -5 +5 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('docxpresso', $options);
```

### 🔵 XSS — `options.php:44` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -44 +44 @@
+                    // FIX: esc_html( $options['parseCharts'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="checkbox" name="options[parseCharts]" value="1" <?php echo isset($options['parseCharts']) ? 'checked' : ''; ?>>
```

### 🔵 XSS — `options.php:54` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -54 +54 @@
+                        // FIX: esc_html( $options['sortNumberFormat'] )   /* or esc_attr / wp_kses_post depending on context */
                         <option value=".," <?php if (isset($options['sortNumberFormat']) && $options['sortNumberFormat'] == '.,') {echo 'selected';} ?> >., (dot: decimal, comma: thousands)</option>
```

### 🔵 XSS — `options.php:55` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -55 +55 @@
+                        // FIX: esc_html( $options['sortNumberFormat'] )   /* or esc_attr / wp_kses_post depending on context */
                         <option value=",." <?php if (isset($options['sortNumberFormat']) && $options['sortNumberFormat'] == ',.') {echo 'selected';} ?> >,. (comma: decimal, point: thousands)</option>
```

### 🔵 XSS — `options.php:69` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -69 +69 @@
+                    // FIX: esc_html( $options['remote'] )   /* or esc_attr / wp_kses_post depending on context */
                     <p><input type="checkbox" name="options[remote]" value="1" <?php if (isset($options['remote']) && $options['remote'] == '1') {echo 'checked';} ?> />  Remote files</p>
```

### 🔶 FILE_UPLOAD — `plugin.php:16` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in docxpresso_call (reach=SHORTCODE) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          docxpresso
Version:         2.6
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      update_option('docxpresso', $options);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
