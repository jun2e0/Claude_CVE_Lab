# Vulnerability Scan Report — `ip-location-block` v1.4.3

- Generated: 2026-12-09 16:31:14Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6ad6d24b716a33dbfb4ceb4adc3998baf5929d9b0999fa64ac51b1b50b4b2332`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 6 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 5 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 RCE — `src/Core/Validator.php:100` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/Core/Validator.php
+++ b/src/Core/Validator.php
@@ -100 +100 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $wp_path[ $key ] ) + allowlist
 			self::$wp_path[ $key ] = Util::slashit( \substr( \parse_url( \call_user_func( $val ), PHP_URL_PATH ), $len ) );
```

### 🟡 XSS — `admin/legacy/includes/class-admin-ajax.php:348` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/legacy/includes/class-admin-ajax.php
+++ b/admin/legacy/includes/class-admin-ajax.php
@@ -348 +348 @@
+// FIX: esc_html( $csv )   /* or esc_attr / wp_kses_post depending on context */
 echo $csv;
```

### 🟢 RCE — `src/Core/HookLoader.php:101` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/Core/HookLoader.php
+++ b/src/Core/HookLoader.php
@@ -101 +101 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 $value   = call_user_func_array(
```

### 🟢 OPTIONS_WRITE — `src/Core/Validator.php:284` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $cache/$settings)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Core/Validator.php
+++ b/src/Core/Validator.php
@@ -284 +284 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return \update_option( self::OPTION_NAME, $cache ? self::$settings = $settings : $settings );
```

### 🟢 OPTIONS_WRITE — `src/Settings/Options.php:447` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Settings/Options.php
+++ b/src/Settings/Options.php
@@ -447 +447 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 Validator::update_option( $settings );
```

### 🔶 SQL_INJECTION — `admin/legacy/class-ip-location-block-admin.php:2042` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $blog_ids reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `admin/legacy/class-ip-location-block-admin.php:34` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in __construct (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `src/Core/Validator.php:1` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in @file:src\Core\Validator.php (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `src/Logging/Logs.php:564` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in backup_logs (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `admin/legacy/class-ip-location-block-admin.php:2049` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `compat/ProviderFacade.php:78` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `src/Core/Validator.php:1132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Core/Validator.php
+++ b/src/Core/Validator.php
@@ -1132 +1132 @@
+				// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 				elseif ( \defined( 'XMLRPC_REQUEST' ) && false !== \stripos( \file_get_contents( 'php://input' ), 'system.multicall' ) ) {
```

### ⚫ LFI — `src/Logging/Logs.php:497` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Logging/Logs.php
+++ b/src/Logging/Logs.php
@@ -497 +497 @@
+				// FIX: use an allowlist; validate_file($1) and restrict to a known base dir
 				file_get_contents( 'php://input' ), '!\s*([<>])\s*!', '$1'
```

### ⚫ XSS — `src/Logging/Logs.php:516` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Logging/Logs.php
+++ b/src/Logging/Logs.php
@@ -516 +516 @@
+				// FIX: esc_html( $files_info )   /* or esc_attr / wp_kses_post depending on context */
 				$files_info     = sanitize_text_field( print_r( $_FILES, true ) );
```

---

```
======================================
Round Summary

Target:          ip-location-block
Version:         1.4.3
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 3
Root Cause:      self::$wp_path[ $key ] = Util::slashit( \substr( \parse_url( \call_user_func( $v
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
