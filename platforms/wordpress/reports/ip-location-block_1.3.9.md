# Vulnerability Scan Report — `ip-location-block` v1.3.9

- Generated: 2026-07-27 05:17:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `89ce58fb0038dc3998932fe863329299417b3e036d1d8b5397fb345a99f30e09`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 RCE — `classes/class-ip-location-block.php:100` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/classes/class-ip-location-block.php
+++ b/classes/class-ip-location-block.php
@@ -100 +100 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $wp_path[ $key ] ) + allowlist
 			self::$wp_path[ $key ] = IP_Location_Block_Util::slashit( substr( parse_url( call_user_func( $val ), PHP_URL_PATH ), $len ) );
```

### 🟡 XSS — `admin/includes/class-admin-ajax.php:348` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-admin-ajax.php
+++ b/admin/includes/class-admin-ajax.php
@@ -348 +348 @@
+// FIX: esc_html( $csv )   /* or esc_attr / wp_kses_post depending on context */
 echo $csv;
```

## Cross-verified false positives

### ⚫ LFI — `classes/class-ip-location-block-logs.php:488` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/class-ip-location-block-logs.php
+++ b/classes/class-ip-location-block-logs.php
@@ -488 +488 @@
+				// FIX: use an allowlist; validate_file($1) and restrict to a known base dir
 				file_get_contents( 'php://input' ), '!\s*([<>])\s*!', '$1'
```

### ⚫ LFI — `classes/class-ip-location-block.php:1119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/class-ip-location-block.php
+++ b/classes/class-ip-location-block.php
@@ -1119 +1119 @@
+				// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 				elseif ( defined( 'XMLRPC_REQUEST' ) && false !== stripos( file_get_contents( 'php://input' ), 'system.multicall' ) ) {
```

### ⚫ XSS — `classes/class-ip-location-block-logs.php:507` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-ip-location-block-logs.php
+++ b/classes/class-ip-location-block-logs.php
@@ -507 +507 @@
+				// FIX: esc_html( $files_info )   /* or esc_attr / wp_kses_post depending on context */
 				$files_info     = sanitize_text_field( print_r( $_FILES, true ) );
```

---

```
======================================
Round Summary

Target:          ip-location-block
Version:         1.3.9
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      self::$wp_path[ $key ] = IP_Location_Block_Util::slashit( substr( parse_url( cal
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
