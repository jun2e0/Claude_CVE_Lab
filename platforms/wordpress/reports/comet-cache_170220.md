# Vulnerability Scan Report — `comet-cache` v170220

- Generated: 2026-08-02 12:31:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `72ca20555498bc8ed9471a1f74e9c207a76215216eff0712914df51911d3c62b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 6 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 LFI — `src/includes/classes/Actions.php:202` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/includes/classes/Actions.php
+++ b/src/includes/classes/Actions.php
@@ -202 +202 @@
+            // FIX: use an allowlist; validate_file($import_file_contents) and restrict to a known base dir
             $import_file_contents = file_get_contents($_FILES[GLOBAL_NS]['tmp_name']['import_options']);
```

### 🔵 PATH_TRAVERSAL — `src/includes/classes/Actions.php:203` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches unlink, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/includes/classes/Actions.php
+++ b/src/includes/classes/Actions.php
@@ -203 +203 @@
+            // FIX: sanitize_file_name( basename( $_FILES[GLOBAL_NS] ) ) + base-dir containment check
             unlink($_FILES[GLOBAL_NS]['tmp_name']['import_options']); // Deleted uploaded file.
```

### 🔵 FILE_DELETE — `src/includes/classes/Actions.php:203` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches unlink, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/includes/classes/Actions.php
+++ b/src/includes/classes/Actions.php
@@ -203 +203 @@
+            // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
             unlink($_FILES[GLOBAL_NS]['tmp_name']['import_options']); // Deleted uploaded file.
```

### 🔵 XSS — `src/includes/classes/MenuPageOptions.php:222` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/includes/classes/MenuPageOptions.php
+++ b/src/includes/classes/MenuPageOptions.php
@@ -222 +222 @@
+            // FIX: esc_html( $_REQUEST[GLOBAL_NS.'_configure_pro_updater'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '   <a href="#" class="plugin-menu-page-panel-heading'.(!empty($_REQUEST[GLOBAL_NS.'_configure_pro_updater']) ? ' open' : '').'" data-pro-version-only="'.(!IS_PRO ? __('pro version only', 'comet-cache') : '').'">'."\n";
```

### 🔵 XSS — `src/includes/classes/MenuPageOptions.php:226` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/includes/classes/MenuPageOptions.php
+++ b/src/includes/classes/MenuPageOptions.php
@@ -226 +226 @@
+            // FIX: esc_html( $_REQUEST[GLOBAL_NS.'_configure_pro_updater'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '   <div class="plugin-menu-page-panel-body'.(!empty($_REQUEST[GLOBAL_NS.'_configure_pro_updater']) ? ' open' : '').' clearfix">'."\n";
```

### 🔵 XSS — `src/includes/classes/MenuPageOptions.php:1251` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/includes/classes/MenuPageOptions.php
+++ b/src/includes/classes/MenuPageOptions.php
@@ -1251 +1251 @@
+            // FIX: esc_html( $_COOKIE[\'my_cookie\'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '      <p>'.__('A Version Salt can be a single variable like <code>$_COOKIE[\'my_cookie\']</code>, or it can be a combination of multiple variables, like <code>$_COOKIE[\'my_cookie\'].$_COOKIE[\'my_other_cookie\']</code>. (When using multiple variables, please separate them with a dot, as shown in the example.)', 'comet-cache').'</p>'."\n";
```

### ⚪ LFI — `src/includes/traits/Shared/TokenUtils.php:189` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/includes/traits/Shared/TokenUtils.php
+++ b/src/includes/traits/Shared/TokenUtils.php
@@ -189 +189 @@
+            // FIX: use an allowlist; validate_file($blog_paths_file) and restrict to a known base dir
             if (!is_file($blog_paths_file) || !in_array($token, unserialize(file_get_contents($blog_paths_file)), true)) {
```

### ⚪ DESERIALIZE — `src/includes/traits/Shared/TokenUtils.php:189` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/includes/traits/Shared/TokenUtils.php
+++ b/src/includes/traits/Shared/TokenUtils.php
@@ -189 +189 @@
+            // FIX: json_decode($blog_paths_file) OR unserialize($blog_paths_file, ['allowed_classes' => false])
             if (!is_file($blog_paths_file) || !in_array($token, unserialize(file_get_contents($blog_paths_file)), true)) {
```

### ⚪ LFI — `src/includes/traits/Shared/TokenUtils.php:241` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/includes/traits/Shared/TokenUtils.php
+++ b/src/includes/traits/Shared/TokenUtils.php
@@ -241 +241 @@
+            // FIX: use an allowlist; validate_file($blog_paths_file) and restrict to a known base dir
             if (!is_file($blog_paths_file) || !in_array($token, unserialize(file_get_contents($blog_paths_file)), true)) {
```

### ⚪ DESERIALIZE — `src/includes/traits/Shared/TokenUtils.php:241` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/includes/traits/Shared/TokenUtils.php
+++ b/src/includes/traits/Shared/TokenUtils.php
@@ -241 +241 @@
+            // FIX: json_decode($blog_paths_file) OR unserialize($blog_paths_file, ['allowed_classes' => false])
             if (!is_file($blog_paths_file) || !in_array($token, unserialize(file_get_contents($blog_paths_file)), true)) {
```

## Cross-verified false positives

### ⚫ HEADER_INJECTION — `src/includes/traits/Ac/NcDebugUtils.php:219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/src/includes/traits/Ac/NcDebugUtils.php
+++ b/src/includes/traits/Ac/NcDebugUtils.php
@@ -219 +219 @@
+                    // FIX: strip CR/LF and sanitize before header( $reason )
                     $reason = __('because a `Status:` header (or an `HTTP/` header) was set via PHP at runtime. The header contains a non-`2xx` status code. This indicates the current page was not loaded successfully. This header might have been set by your hosting company, by WordPress itself; or by one of your themes/plugins.', 'comet-cache');
```

### ⚫ XSS — `src/includes/classes/MenuPageOptions.php:1256` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/includes/classes/MenuPageOptions.php
+++ b/src/includes/classes/MenuPageOptions.php
@@ -1256 +1256 @@
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
             echo '      <table style="width:100%;"><tr><td style="width:1px; font-weight:bold; white-space:pre;">PROTOCOL.HOST.URI.v.</td><td><input type="text" name="'.esc_attr(GLOBAL_NS).'[saveOptions][version_salt]" value="'.esc_attr($this->plugin->options['version_salt']).'" class="monospace" placeholder="$_COOKIE[\'my_cookie\']" /></td><td style="width:1px; font-weight:bold; white-space:pre;"></td></tr></table>'."\n";
```

---

```
======================================
Round Summary

Target:          comet-cache
Version:         170220
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      10  FalsePositives(x-verified): 2
Root Cause:      $import_file_contents = file_get_contents($_FILES[GLOBAL_NS]['tmp_name']['import
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
