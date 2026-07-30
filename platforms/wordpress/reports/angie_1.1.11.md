# Vulnerability Scan Report — `angie` v1.1.11

- Generated: 2026-07-30 10:28:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8029379653c3fc941de9872f4bba154e2d7b71a2c926c0a2ca49cfef30999387`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 PLUGIN_INSTALL — `modules/theme-manager/components/theme-activator.php:91` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `switch_theme`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches switch_theme with no sanitizer/guard on the path. Dataflow: PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches switch_theme

**Suggested fix (diff):**

```diff
--- a/modules/theme-manager/components/theme-activator.php
+++ b/modules/theme-manager/components/theme-activator.php
@@ -91 +91 @@
+		// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 		switch_theme( $stylesheet );
```

### 🟢 OPTIONS_WRITE — `modules/angie-settings/components/settings.php:190` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/modules/angie-settings/components/settings.php
+++ b/modules/angie-settings/components/settings.php
@@ -190 +190 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $updated = \update_option( $option_name, $json_value );
```

### 🟢 PLUGIN_INSTALL — `modules/theme-manager/components/theme-installer.php:88` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `install_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches install_plugin

**Suggested fix (diff):**

```diff
--- a/modules/theme-manager/components/theme-installer.php
+++ b/modules/theme-manager/components/theme-installer.php
@@ -88 +88 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $result = $upgrader->install( $api->download_link );
```

## Cross-verified false positives

### ⚫ RCE — `modules/super-admin/classes/php-executor.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `eval`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $code)]: taint reaches eval

**Suggested fix (diff):**

```diff
--- a/modules/super-admin/classes/php-executor.php
+++ b/modules/super-admin/classes/php-executor.php
@@ -49 +49 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $return_value ) + allowlist
 $return_value = eval( $code ); // @codingStandardsIgnoreLine
```

### ⚫ XSS — `modules/super-admin/classes/php-executor.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $code)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/modules/super-admin/classes/php-executor.php
+++ b/modules/super-admin/classes/php-executor.php
@@ -63 +63 @@
+// FIX: esc_html( $return_value )   /* or esc_attr / wp_kses_post depending on context */
 $return_value = print_r( $return_value, true );
```

### ⚫ LFI — `modules/super-admin/classes/rest-api-controller.php:216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/modules/super-admin/classes/rest-api-controller.php
+++ b/modules/super-admin/classes/rest-api-controller.php
@@ -216 +216 @@
+// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 $content = file_get_contents( $resolved ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

---

```
======================================
Round Summary

Target:          angie
Version:         1.1.11
Finding:         plugin_install via switch_theme
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 3
Root Cause:      switch_theme( $stylesheet );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
