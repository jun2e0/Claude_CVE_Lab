# Vulnerability Scan Report — `seo-ultimate` v7.6.5.9

- Generated: 2026-08-03 03:29:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7844a165ddbe48b22574ca5f613949b3bca5b2afb7fcc3b2e40a60afd3c7304c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 16 |
| 🔵 inconclusive_authgated | 6 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `modules/settings/settings-data.php:69` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/modules/settings/settings-data.php
+++ b/modules/settings/settings-data.php
@@ -69 +69 @@
+					// FIX: use an allowlist; validate_file($import) and restrict to a known base dir
 					$import = base64_decode(file_get_contents($file));
```

### 🟡 XSS — `modules/class.su-module.php:1163` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/class.su-module.php
+++ b/modules/class.su-module.php
@@ -1163 +1163 @@
+// FIX: esc_html( $page_links_text )   /* or esc_attr / wp_kses_post depending on context */
 echo $page_links_text;
```

### 🟡 XSS — `modules/class.su-module.php:1264` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/class.su-module.php
+++ b/modules/class.su-module.php
@@ -1264 +1264 @@
+// FIX: esc_html( $page_links_text )   /* or esc_attr / wp_kses_post depending on context */
 echo $page_links_text;
```

### 🟢 LFI — `includes/jlfunctions/io.php:72` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $path)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/jlfunctions/io.php
+++ b/includes/jlfunctions/io.php
@@ -72 +72 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 $handle = @fopen($path, 'r');
```

### 🟢 OPTIONS_WRITE — `modules/class.su-module.php:2685` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/modules/class.su-module.php
+++ b/modules/class.su-module.php
@@ -2685 +2685 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('seo_ultimate', $psdata);
```

### 🟢 OPTIONS_WRITE — `modules/modules/modules.php:41` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/modules/modules/modules.php
+++ b/modules/modules/modules.php
@@ -41 +41 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('seo_ultimate', $psdata);
```

### 🟢 XSS — `modules/modules/modules.php:181` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/modules/modules.php
+++ b/modules/modules/modules.php
@@ -181 +181 @@
+// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 echo "\t\t\t\t<input type='hidden' name='su-$key-module-status' id='su-$key-module-status' value='$currentstatus' />\n";
```

### 🟢 RCE — `modules/rich-snippets/rich-snippets.php:254` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $property_data)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/modules/rich-snippets/rich-snippets.php
+++ b/modules/rich-snippets/rich-snippets.php
@@ -254 +254 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 $value = call_user_func_array($valfunc[0], $valfunc_args);
```

### 🟢 XSS — `modules/settings/settings-data.php:60` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/settings/settings-data.php
+++ b/modules/settings/settings-data.php
@@ -60 +60 @@
+// FIX: esc_html( $export )   /* or esc_attr / wp_kses_post depending on context */
 echo $export;
```

### 🟢 DESERIALIZE — `modules/settings/settings-data.php:71` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/modules/settings/settings-data.php
+++ b/modules/settings/settings-data.php
@@ -71 +71 @@
+// FIX: json_decode($import) OR unserialize($import, ['allowed_classes' => false])
 $import = unserialize($import);
```

### 🟢 OPTIONS_WRITE — `modules/settings/settings-data.php:76` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/modules/settings/settings-data.php
+++ b/modules/settings/settings-data.php
@@ -76 +76 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('seo_ultimate', $psdata);
```

### 🟢 OPTIONS_WRITE — `modules/settings/settings-data.php:83` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/modules/settings/settings-data.php
+++ b/modules/settings/settings-data.php
@@ -83 +83 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option("seo_ultimate_module_$key", $msdata);
```

### 🟢 OPTIONS_WRITE — `modules/settings/settings-data.php:107` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/modules/settings/settings-data.php
+++ b/modules/settings/settings-data.php
@@ -107 +107 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('seo_ultimate', $psdata);
```

### 🟢 OPTIONS_WRITE — `plugin/class.seo-ultimate.php:163` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/plugin/class.seo-ultimate.php
+++ b/plugin/class.seo-ultimate.php
@@ -163 +163 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if ($oldversion != $version) update_option('seo_ultimate', $psdata);
```

### 🟢 OPTIONS_WRITE — `plugin/class.seo-ultimate.php:297` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/plugin/class.seo-ultimate.php
+++ b/plugin/class.seo-ultimate.php
@@ -297 +297 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if ($save) update_option('seo_ultimate', $psdata);
```

### 🟢 OPTIONS_WRITE — `plugin/class.seo-ultimate.php:323` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/plugin/class.seo-ultimate.php
+++ b/plugin/class.seo-ultimate.php
@@ -323 +323 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('seo_ultimate', $psdata);
```

### 🟢 OPTIONS_WRITE — `plugin/class.seo-ultimate.php:376` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/plugin/class.seo-ultimate.php
+++ b/plugin/class.seo-ultimate.php
@@ -376 +376 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('seo_ultimate', $psdata);
```

### 🟢 OPTIONS_WRITE — `plugin/class.seo-ultimate.php:573` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/plugin/class.seo-ultimate.php
+++ b/plugin/class.seo-ultimate.php
@@ -573 +573 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if ($newmodules != $oldmodules) update_option('seo_ultimate', $psdata);
```

### 🟢 OPTIONS_WRITE — `plugin/class.seo-ultimate.php:1791` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/plugin/class.seo-ultimate.php
+++ b/plugin/class.seo-ultimate.php
@@ -1791 +1791 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('seo_ultimate', $psdata);
```

### 🔵 LFI — `plugin/class.seo-ultimate.php:1872` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/plugin/class.seo-ultimate.php
+++ b/plugin/class.seo-ultimate.php
@@ -1872 +1872 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include = empty($_GET['types']) ? array() : explode(',', $_GET['types']);
```

### 🔵 LFI — `plugin/class.seo-ultimate.php:1874` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/plugin/class.seo-ultimate.php
+++ b/plugin/class.seo-ultimate.php
@@ -1874 +1874 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		if ((!$include || in_array('home', $include)) && sustr::ihas($_GET['q'], 'home')) {
```

### 🔵 LFI — `plugin/class.seo-ultimate.php:1883` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/plugin/class.seo-ultimate.php
+++ b/plugin/class.seo-ultimate.php
@@ -1883 +1883 @@
+			// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 			if ($include && !in_array('posttype', $include) && !in_array('posttype_' . $posttypeobj->name, $include))
```

### 🔵 LFI — `plugin/class.seo-ultimate.php:1917` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/plugin/class.seo-ultimate.php
+++ b/plugin/class.seo-ultimate.php
@@ -1917 +1917 @@
+			// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 			if ($include && !in_array('taxonomy', $include) && !in_array('taxonomy_' . $posttypeobj->name, $include))
```

### 🔵 LFI — `plugin/class.seo-ultimate.php:1937` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/plugin/class.seo-ultimate.php
+++ b/plugin/class.seo-ultimate.php
@@ -1937 +1937 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		if (!$include || in_array('author', $include)) {
```

### 🔵 LFI — `plugin/class.seo-ultimate.php:1957` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/plugin/class.seo-ultimate.php
+++ b/plugin/class.seo-ultimate.php
@@ -1957 +1957 @@
+		// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 		if ($this->module_exists('internal-link-aliases') && (!$include || in_array('internal-link-alias', $include))) {
```

## Cross-verified false positives

### ⚫ RCE — `plugin/class.seo-ultimate.php:498` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [second-order stored->read]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/plugin/class.seo-ultimate.php
+++ b/plugin/class.seo-ultimate.php
@@ -498 +498 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $oldmodules[$module] ) + allowlist
 if (!isset($oldmodules[$module]) && call_user_func(array($class, 'get_default_status')) == SU_MODULE_DISABLED)
```

### ⚫ XSS — `modules/autolinks/content-autolinks.php:408` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/autolinks/content-autolinks.php
+++ b/modules/autolinks/content-autolinks.php
@@ -408 +408 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo $this->get_input_element('hidden', '_link_guid', $guid);
```

---

```
======================================
Round Summary

Target:          seo-ultimate
Version:         7.6.5.9
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      25  FalsePositives(x-verified): 2
Root Cause:      $import = base64_decode(file_get_contents($file));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
