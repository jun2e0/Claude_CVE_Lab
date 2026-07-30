# Vulnerability Scan Report — `seraphinite-accelerator` v2.29.19

- Generated: 2026-07-30 01:13:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `040da8b4315177522f6ce1abff11ce981dc376fcad635242b35b038eb288c908`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 19 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 7 |
| ⚫ likely_false_positive | 6 |

> Knowledge base has 34 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `Cmn/Plugin.php:803` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/Cmn/Plugin.php
+++ b/Cmn/Plugin.php
@@ -803 +803 @@
+			// FIX: strip CR/LF and sanitize before header( $_REQUEST[ 'rt' ] )
 			@header( 'X-Seraph-Accel-test: M_TEST_' . ($_REQUEST[ 'rt' ]??'') );
```

### 🟠 XSS — `Cmn/Plugin.php:804` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/Cmn/Plugin.php
+++ b/Cmn/Plugin.php
@@ -804 +804 @@
+			// FIX: esc_html( $_REQUEST[ 'rt' ] )   /* or esc_attr / wp_kses_post depending on context */
 			echo( Gen::SanitizeId( 'M_TEST_' . ($_REQUEST[ 'rt' ]??'') ) );
```

### 🟢 RCE — `Cmn/Gen.php:278` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $args/$name)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/Cmn/Gen.php
+++ b/Cmn/Gen.php
@@ -278 +278 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $name ) + allowlist
 return( Gen::DoesFuncExist( $name ) ? call_user_func_array( $name, $args ) : $def );
```

### 🟢 PATH_TRAVERSAL — `Cmn/Gen.php:846` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $path)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/Cmn/Gen.php
+++ b/Cmn/Gen.php
@@ -846 +846 @@
+// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 else if( !@unlink( $path ) )
```

### 🟢 LFI — `Cmn/Gen.php:907` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $filename)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/Cmn/Gen.php
+++ b/Cmn/Gen.php
@@ -907 +907 @@
+// FIX: use an allowlist; validate_file($h) and restrict to a known base dir
 $h = @fopen( $filename, $mode, $use_include_path );
```

### 🟢 PATH_TRAVERSAL — `Cmn/Gen.php:1096` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/Cmn/Gen.php
+++ b/Cmn/Gen.php
@@ -1096 +1096 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 return( @file_exists( $file ) ? @unlink( $file ) : null );
```

### 🟢 LFI — `Cmn/Gen.php:1106` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/Cmn/Gen.php
+++ b/Cmn/Gen.php
@@ -1106 +1106 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 return( @file_exists( $file ) ? @file_get_contents( $file ) : false );
```

### 🟢 PATH_TRAVERSAL — `Cmn/Gen.php:1143` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $data/$file)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/Cmn/Gen.php
+++ b/Cmn/Gen.php
@@ -1143 +1143 @@
+// FIX: sanitize_file_name( basename( $fileTmp ) ) + base-dir containment check
 if( @file_put_contents( $fileTmp, $data ) !== false )
```

### 🟢 PATH_TRAVERSAL — `Cmn/Gen.php:1148` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $data/$file)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/Cmn/Gen.php
+++ b/Cmn/Gen.php
@@ -1148 +1148 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 @unlink( $file );
```

### 🟢 PATH_TRAVERSAL — `Cmn/Gen.php:1168` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $data/$file)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/Cmn/Gen.php
+++ b/Cmn/Gen.php
@@ -1168 +1168 @@
+// FIX: sanitize_file_name( basename( $fileTmp ) ) + base-dir containment check
 @unlink( $fileTmp );
```

### 🟢 PATH_TRAVERSAL — `Cmn/Gen.php:1613` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file/$text)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/Cmn/Gen.php
+++ b/Cmn/Gen.php
@@ -1613 +1613 @@
+// FIX: sanitize_file_name( basename( $stm ) ) + base-dir containment check
 @fwrite( $stm, $text );
```

### 🟢 PATH_TRAVERSAL — `Cmn/Gen.php:1636` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/Cmn/Gen.php
+++ b/Cmn/Gen.php
@@ -1636 +1636 @@
+// FIX: sanitize_file_name( basename( $fileHtaccess ) ) + base-dir containment check
 @file_put_contents( $fileHtaccess, 'Options -Indexes' );
```

### 🟢 PATH_TRAVERSAL — `Cmn/Gen.php:1645` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file)]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/Cmn/Gen.php
+++ b/Cmn/Gen.php
@@ -1645 +1645 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 @rename( $file, $filePrev );
```

### 🟢 PATH_TRAVERSAL — `Cmn/Gen.php:1654` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/Cmn/Gen.php
+++ b/Cmn/Gen.php
@@ -1654 +1654 @@
+// FIX: sanitize_file_name( basename( $filePrev ) ) + base-dir containment check
 @unlink( $filePrev );
```

### 🟢 RCE — `Cmn/Plugin.php:2537` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $args/$userFuncId)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/Cmn/Plugin.php
+++ b/Cmn/Plugin.php
@@ -2537 +2537 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $res ) + allowlist
 $res = call_user_func( $userFuncId, $args );
```

### 🟢 HEADER_INJECTION — `cache_ex.php:15` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $allowExtCache/$settCache)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/cache_ex.php
+++ b/cache_ex.php
@@ -15 +15 @@
+// FIX: strip CR/LF and sanitize before header( $settCache )
 @header( 'Cache-Control: public, max-age=' . Gen::GetArrField( $settCache, array( 'srvShrdTtl' ), 3600 ) . ', s-maxage=' . Gen::GetArrField( $settCache, array( 'srvShrdTtl' ), 3600 ) );
```

### 🟢 HEADER_INJECTION — `cache_ex.php:69` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $data/$sett/$state)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/cache_ex.php
+++ b/cache_ex.php
@@ -69 +69 @@
+// FIX: strip CR/LF and sanitize before header( $debugInfo )
 @header( 'X-Seraph-Accel-Cache: 2.29.19;' . $debugInfo );
```

### 🟢 HEADER_INJECTION — `cache_ex.php:205` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $allowExtCache/$dsc/$dscFileTm/$reason/$sett/$settCache)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/cache_ex.php
+++ b/cache_ex.php
@@ -205 +205 @@
+// FIX: strip CR/LF and sanitize before header( $ctxData[ 'contentLen' ] )
 @header( 'Content-Length: '. $ctxData[ 'contentLen' ] );
```

### 🟢 HEADER_INJECTION — `cache_ex.php:234` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $allowExtCache/$dsc/$dscFileTm/$reason/$sett/$settCache)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/cache_ex.php
+++ b/cache_ex.php
@@ -234 +234 @@
+// FIX: strip CR/LF and sanitize before header( $hash )
 @header( 'ETag: "' . $hash . '"' );
```

### 🟢 LFI — `cache_ex.php:302` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $oiCf)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/cache_ex.php
+++ b/cache_ex.php
@@ -302 +302 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file = @fopen( $oiCf[ 'path' ], 'rb' );
```

### 🟢 XSS — `cache_ex.php:668` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $data)]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/cache_ex.php
+++ b/cache_ex.php
@@ -668 +668 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 print( $data );
```

### 🔵 XSS — `Cmn/Plugin.php:2495` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Cmn/Plugin.php
+++ b/Cmn/Plugin.php
@@ -2495 +2495 @@
+			// FIX: esc_html( $hr )   /* or esc_attr / wp_kses_post depending on context */
 			echo( Plugin::ReloadWithPostOpResEx( array( 'saveSettings' => $hr ), $redir ) );
```

### ⚪ DESERIALIZE — `Cmn/Plugin.php:819` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Cmn/Plugin.php
+++ b/Cmn/Plugin.php
@@ -819 +819 @@
+			// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 			$data = Gen::GetArrField( @unserialize( ( string )Gen::FileContentExclusive_Get( $h ) ), array( 'data' ), array() );
```

### ⚪ DESERIALIZE — `Cmn/Plugin.php:850` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Cmn/Plugin.php
+++ b/Cmn/Plugin.php
@@ -850 +850 @@
+					// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 					$data = Gen::GetArrField( @unserialize( ( string )Gen::FileContentExclusive_Get( $h ) ), array( 'data' ), array() );
```

### ⚪ DESERIALIZE — `Cmn/Plugin.php:888` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Cmn/Plugin.php
+++ b/Cmn/Plugin.php
@@ -888 +888 @@
+			// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 			$data = Gen::GetArrField( @unserialize( ( string )Gen::FileContentExclusive_Get( $h ) ), array( 'data' ), array() );
```

### ⚪ DESERIALIZE — `Cmn/Plugin.php:945` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Cmn/Plugin.php
+++ b/Cmn/Plugin.php
@@ -945 +945 @@
+				// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 				$data = Gen::GetArrField( @unserialize( ( string )Gen::FileContentExclusive_Get( $h ) ), array( 'data' ), array() );
```

### ⚪ DESERIALIZE — `Cmn/Plugin.php:1140` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Cmn/Plugin.php
+++ b/Cmn/Plugin.php
@@ -1140 +1140 @@
+		// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 		$data = Gen::GetArrField( @unserialize( Gen::FileContentExclusive_Get( $h, '' ) ), array( 'data' ), array() );
```

### ⚪ DESERIALIZE — `Cmn/Plugin.php:1210` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Cmn/Plugin.php
+++ b/Cmn/Plugin.php
@@ -1210 +1210 @@
+		// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 		$data = Gen::GetArrField( @unserialize( Gen::FileContentExclusive_Get( $h, '' ) ), array( 'data' ), array() );
```

### ⚪ DESERIALIZE — `Cmn/Plugin.php:1250` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Cmn/Plugin.php
+++ b/Cmn/Plugin.php
@@ -1250 +1250 @@
+		// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 		$data = Gen::GetArrField( @unserialize( Gen::FileContentExclusive_Get( $h, '' ) ), array( 'data' ), array() );
```

## Cross-verified false positives

### ⚫ LFI — `Cmn/Plugin.php:2051` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/Cmn/Plugin.php
+++ b/Cmn/Plugin.php
@@ -2051 +2051 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = file_get_contents( 'php://input' );
```

### ⚫ LFI — `cache.php:206` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/cache.php
+++ b/cache.php
@@ -206 +206 @@
+									// FIX: use an allowlist; validate_file($HTTP_RAW_POST_DATA) and restrict to a known base dir
 									$HTTP_RAW_POST_DATA = file_get_contents( 'php://input' );
```

### ⚫ LFI — `common.php:3318` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $filePath)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/common.php
+++ b/common.php
@@ -3318 +3318 @@
+// FIX: use an allowlist; validate_file($filePath) and restrict to a known base dir
 return( @unserialize( @file_get_contents( $filePath ) ) );
```

### ⚫ DESERIALIZE — `common.php:3318` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $filePath)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/common.php
+++ b/common.php
@@ -3318 +3318 @@
+// FIX: json_decode($filePath) OR unserialize($filePath, ['allowed_classes' => false])
 return( @unserialize( @file_get_contents( $filePath ) ) );
```

### ⚫ LFI — `common.php:4938` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $data/$fileCtl)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/common.php
+++ b/common.php
@@ -4938 +4938 @@
+// FIX: use an allowlist; validate_file($dataPrev) and restrict to a known base dir
 $dataPrev = @file_get_contents( $fileCtl . '.dat' );
```

### ⚫ DESERIALIZE — `common.php:4962` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $data/$fileCtl)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/common.php
+++ b/common.php
@@ -4962 +4962 @@
+// FIX: json_decode($dataPrev) OR unserialize($dataPrev, ['allowed_classes' => false])
 $dataPrev = @unserialize( $dataPrev );
```

---

```
======================================
Round Summary

Target:          seraphinite-accelerator
Version:         2.29.19
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      29  FalsePositives(x-verified): 6
Root Cause:      @header( 'X-Seraph-Accel-test: M_TEST_' . ($_REQUEST[ 'rt' ]??'') );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
