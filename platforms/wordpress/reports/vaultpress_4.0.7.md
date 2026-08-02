# Vulnerability Scan Report — `vaultpress` v4.0.7

- Generated: 2026-08-02 05:03:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `46dd4f447c3ae437849f63f133c9f15e56050a549acd107b4136c0022adb4ea4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 7 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 7 |
| ⚪ needs_review | 6 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `vaultpress.php:291` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $key/$value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -291 +291 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	function update_option( $key, $value ) {
```

### 🟠 OPTIONS_WRITE — `vaultpress.php:1621` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -1621 +1621 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			$this->update_option( 'connection_error_code', $connect['faultCode'] );
```

### 🟠 OPTIONS_WRITE — `vaultpress.php:1622` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -1622 +1622 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			$this->update_option( 'connection_error_message', $connect['faultString'] );
```

### 🟠 DESERIALIZE — `vaultpress.php:1631` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -1631 +1631 @@
+			// FIX: json_decode($connect['signatures']) OR unserialize($connect['signatures'], ['allowed_classes' => false])
 			add_option( '_vp_signatures', maybe_unserialize( $connect['signatures'] ), '', 'no' );
```

### 🟠 OPTIONS_WRITE — `vaultpress.php:1631` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches add_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches add_option

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -1631 +1631 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			add_option( '_vp_signatures', maybe_unserialize( $connect['signatures'] ), '', 'no' );
```

### 🟠 OPTIONS_WRITE — `vaultpress.php:1641` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -1641 +1641 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				$this->update_option( 'connection_error_code', $connect['faultCode'] );
```

### 🟠 OPTIONS_WRITE — `vaultpress.php:1642` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -1642 +1642 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				$this->update_option( 'connection_error_message', $connect['faultString'] );
```

### 🟢 OPTIONS_WRITE — `vaultpress.php:744` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -744 +744 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $this->update_option( 'connection_error_code',    $response['faultCode'] );
```

### 🟢 OPTIONS_WRITE — `vaultpress.php:759` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -759 +759 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $this->update_option( 'key', $response['key'] );
```

### 🟢 OPTIONS_WRITE — `vaultpress.php:2863` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -2863 +2863 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $this->auto_register_option, wp_json_encode( $registration, JSON_UNESCAPED_SLASHES ) );
```

### 🟢 OPTIONS_WRITE — `vaultpress.php:2884` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -2884 +2884 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $this->auto_register_option, wp_json_encode( $registration, JSON_UNESCAPED_SLASHES ) );
```

### 🔵 RCE — `vaultpress.php:1863` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `eval`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches eval, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -1863 +1863 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $syntax_check ) + allowlist
 				$syntax_check = @eval( 'return true;' . $code );
```

### 🔵 RCE — `vaultpress.php:1866` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `eval`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches eval, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -1866 +1866 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 				$this->response( eval( $code . ';' ) );
```

### 🔵 XSS — `vaultpress.php:2096` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -2096 +2096 @@
+						// FIX: esc_html( $signatures )   /* or esc_attr / wp_kses_post depending on context */
 						if ( !$signatures ) die( 'naughty naughty' );
```

### 🔵 XSS — `vaultpress.php:2100` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -2100 +2100 @@
+						// FIX: esc_html( $columns )   /* or esc_attr / wp_kses_post depending on context */
 						if ( !$columns ) die( 'naughty naughty' );
```

### 🔵 XSS — `vaultpress.php:2103` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -2103 +2103 @@
+						// FIX: esc_html( $columns )   /* or esc_attr / wp_kses_post depending on context */
 						if ( !$columns ) die( 'naughty naughty' );
```

### 🔵 OPTIONS_WRITE — `vaultpress.php:2222` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches delete_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -2222 +2222 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						$this->response( delete_option( $key ) );
```

### 🔵 OPTIONS_WRITE — `vaultpress.php:2227` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -2227 +2227 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				$this->response( update_option( $key, $val ) );
```

### ⚪ OPTIONS_WRITE — `vaultpress.php:306` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -306 +306 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	function delete_option( $key ) {
```

### ⚪ OPTIONS_WRITE — `vaultpress.php:1045` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -1045 +1045 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( '_vp_config_option_name_ignore', $val );
```

### ⚪ OPTIONS_WRITE — `vaultpress.php:1049` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -1049 +1049 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( '_vp_config_post_meta_name_ignore', $val );
```

### ⚪ OPTIONS_WRITE — `vaultpress.php:1053` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -1053 +1053 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( '_vp_config_should_ignore_files', $val );
```

### ⚪ SSRF — `vaultpress.php:1512` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -1512 +1512 @@
+			// FIX: wp_http_validate_url( $r ) + host allowlist before the request
 			$r = wp_remote_get( $url=sprintf( "%s://%s/%s?cidr_ranges=1", $protocol, $hostname, $path ), $args );
```

### ⚪ XSS — `vaultpress.php:1746` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -1746 +1746 @@
+		// FIX: esc_html( $code )   /* or esc_attr / wp_kses_post depending on context */
 		echo $code;
```

## Cross-verified false positives

### ⚫ DESERIALIZE — `vaultpress.php:1874` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches unserialize, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -1874 +1874 @@
+					// FIX: json_decode($_POST['pings']) OR unserialize($_POST['pings'], ['allowed_classes' => false])
 					foreach( unserialize( $_POST['pings'] ) as $ping ) {
```

### ⚫ DESERIALIZE — `vaultpress.php:2098` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches unserialize, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -2098 +2098 @@
+						// FIX: json_decode($this) OR unserialize($this, ['allowed_classes' => false])
 						$this->response( $bdb->diff( unserialize( base64_decode( $signatures ) ) ) );
```

### ⚫ DESERIALIZE — `vaultpress.php:2101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches unserialize, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -2101 +2101 @@
+						// FIX: json_decode($this) OR unserialize($this, ['allowed_classes' => false])
 						$this->response( $bdb->count( unserialize( $columns ) ) );
```

### ⚫ DESERIALIZE — `vaultpress.php:2104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches unserialize, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -2104 +2104 @@
+						// FIX: json_decode($this) OR unserialize($this, ['allowed_classes' => false])
 						$this->response( $bdb->get_cols( unserialize( $columns ), $limit, $offset, $where ) );
```

### ⚫ DESERIALIZE — `vaultpress.php:2226` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches maybe_unserialize, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -2226 +2226 @@
+				// FIX: json_decode($val) OR unserialize($val, ['allowed_classes' => false])
 				$val = maybe_unserialize( base64_decode( $_POST['val'] ) );
```

### ⚫ HEADER_INJECTION — `vaultpress.php:2569` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vaultpress.php
+++ b/vaultpress.php
@@ -2569 +2569 @@
+			// FIX: strip CR/LF and sanitize before header( $_GET['re'] )
 			header( sprintf( 'X-VP-Encoded: X%d', abs( intval( $_GET['re'] ) ) ) );
```

---

```
======================================
Round Summary

Target:          vaultpress
Version:         4.0.7
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      24  FalsePositives(x-verified): 6
Root Cause:      function update_option( $key, $value ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
