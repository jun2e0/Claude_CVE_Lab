# Vulnerability Scan Report — `ip-geo-block` v3.0.17.4

- Generated: 2026-07-23 08:10:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `09346f3174ae65a0769628afdd1ffd61003fe8ec6f1b3af0cfff5c28a7cb1c48`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `classes/class-ip-geo-block-logs.php:471` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/classes/class-ip-geo-block-logs.php
+++ b/classes/class-ip-geo-block-logs.php
@@ -471 +471 @@
+				// FIX: esc_html( $posts['FILES'] )   /* or esc_attr / wp_kses_post depending on context */
 				$posts['FILES'] = str_replace( PHP_EOL, ' ', print_r( $_FILES, TRUE ) );
```

### 🟠 LFI — `classes/class-ip-geo-block.php:62` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/classes/class-ip-geo-block.php
+++ b/classes/class-ip-geo-block.php
@@ -62 +62 @@
+		// FIX: use an allowlist; validate_file($key) and restrict to a known base dir
 		file_exists( $key = IP_Geo_Block_Util::unslashit( $settings['api_dir'] ) . '/drop-in.php' ) and include( $key );
```

### 🟠 RCE — `classes/class-ip-geo-block.php:84` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/classes/class-ip-geo-block.php
+++ b/classes/class-ip-geo-block.php
@@ -84 +84 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $wp_path[ $key ] ) + allowlist
 			self::$wp_path[ $key ] = IP_Geo_Block_Util::slashit( substr( parse_url( call_user_func( $val ), PHP_URL_PATH ), $len ) );
```

### 🟢 RCE — `classes/class-ip-geo-block-load.php:85` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/classes/class-ip-geo-block-load.php
+++ b/classes/class-ip-geo-block-load.php
@@ -85 +85 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 $value = call_user_func_array(
```

## Cross-verified false positives

### ⚫ LFI — `classes/class-ip-geo-block-logs.php:450` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/class-ip-geo-block-logs.php
+++ b/classes/class-ip-geo-block-logs.php
@@ -450 +450 @@
+				// FIX: use an allowlist; validate_file($1) and restrict to a known base dir
 				file_get_contents( 'php://input' ), '!\s*([<>])\s*!', '$1'
```

### ⚫ LFI — `classes/class-ip-geo-block.php:797` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/class-ip-geo-block.php
+++ b/classes/class-ip-geo-block.php
@@ -797 +797 @@
+				// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 				elseif ( defined( 'XMLRPC_REQUEST' ) && FALSE !== stripos( file_get_contents( 'php://input' ), 'system.multicall' ) )
```

### ⚫ LFI — `rewrite.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/rewrite.php
+++ b/rewrite.php
@@ -113 +113 @@
+		// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 		if ( ! @chdir( dirname( $path ) ) || FALSE === ( @include basename( $path ) ) )
```

---

```
======================================
Round Summary

Target:          ip-geo-block
Version:         3.0.17.4
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 3
Root Cause:      $posts['FILES'] = str_replace( PHP_EOL, ' ', print_r( $_FILES, TRUE ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
