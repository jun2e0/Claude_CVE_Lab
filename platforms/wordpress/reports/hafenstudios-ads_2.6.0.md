# Vulnerability Scan Report — `hafenstudios-ads` v2.6.0

- Generated: 2026-09-17 11:28:31Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `83f7d7fed888690046c16e65fb8db470276eae547d60a014c56e07f4da0719fe`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `includes/class-adjet-data.php:139` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $blocks)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-adjet-data.php
+++ b/includes/class-adjet-data.php
@@ -139 +139 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option( ADJET_OPTION_KEY, array_values( $blocks ) );
```

### 🟢 OPTIONS_WRITE — `includes/class-adjet-data.php:1150` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $key)]: taint reaches add_option

**Suggested fix (diff):**

```diff
--- a/includes/class-adjet-data.php
+++ b/includes/class-adjet-data.php
@@ -1150 +1150 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 add_option( self::AI_KEY_OPTION, $encoded, '', 'no' );
```

### 🟢 OPTIONS_WRITE — `includes/class-adjet-data.php:1216` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $token)]: taint reaches add_option

**Suggested fix (diff):**

```diff
--- a/includes/class-adjet-data.php
+++ b/includes/class-adjet-data.php
@@ -1216 +1216 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 add_option( $option, $encoded, '', 'no' );
```

### 🟢 OPTIONS_WRITE — `includes/class-adjet-splittest.php:137` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $blocks)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-adjet-splittest.php
+++ b/includes/class-adjet-splittest.php
@@ -137 +137 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::STARTED_OPTION, $map, false );
```

### 🔵 HEADER_INJECTION — `admin/class-adjet-admin.php:508` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches header, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-adjet-admin.php
+++ b/admin/class-adjet-admin.php
@@ -508 +508 @@
+			// FIX: strip CR/LF and sanitize before header( $json )
 			header( 'Content-Length: ' . strlen( $json ) );
```

### 🔵 XSS — `admin/class-adjet-admin.php:509` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-adjet-admin.php
+++ b/admin/class-adjet-admin.php
@@ -509 +509 @@
+			// FIX: esc_html( $json )   /* or esc_attr / wp_kses_post depending on context */
 			echo $json; // phpcs:ignore WordPress.Security.EscapeOutput
```

### 🔵 LFI — `admin/class-adjet-admin.php:541` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-adjet-admin.php
+++ b/admin/class-adjet-admin.php
@@ -541 +541 @@
+					// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 					$json = file_get_contents( $file['tmp_name'] ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.Security.ValidatedSanitizedInput
```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-adjet-stats.php:84` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_track is [NO-GUARD | HIGH] with guard=wp_ajax_adjet_track,wp_ajax_nopriv_adjet_track and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/class-adjet-admin.php:3983` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-adjet-admin.php
+++ b/admin/class-adjet-admin.php
@@ -3983 +3983 @@
+				// FIX: esc_html( $_GET['imported'] )   /* or esc_attr / wp_kses_post depending on context */
 				printf( esc_html__( '%d ad block(s) imported.', 'hafenstudios-ads' ), absint( $_GET['imported'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

### ⚫ XSS — `admin/class-adjet-admin.php:3987` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-adjet-admin.php
+++ b/admin/class-adjet-admin.php
@@ -3987 +3987 @@
+				// FIX: esc_html( $_GET['import_error'] )   /* or esc_attr / wp_kses_post depending on context */
 				<div class="notice notice-error is-dismissible"><p><?php echo esc_html( rawurldecode( wp_unslash( $_GET['import_error'] ) ) ); // phpcs:ignore WordPress.Security ?></p></div>
```

---

```
======================================
Round Summary

Target:          hafenstudios-ads
Version:         2.6.0
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      8  FalsePositives(x-verified): 2
Root Cause:      return update_option( ADJET_OPTION_KEY, array_values( $blocks ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
