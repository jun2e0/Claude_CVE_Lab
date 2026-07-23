# Vulnerability Scan Report — `popup-maker` v1.23.0

- Generated: 2026-07-23 00:33:10Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `56bf9fadf33fbfa17b0a8819f44060b04b610503b0bd654dc55f37e74a99c7e1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 9 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟠 LFI — `classes/RestAPI/ObjectSearch.php:89` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/classes/RestAPI/ObjectSearch.php
+++ b/classes/RestAPI/ObjectSearch.php
@@ -89 +89 @@
+		// FIX: use an allowlist; validate_file($included) and restrict to a known base dir
 		$included    = $request->get_param( 'include' ) ?: [];
```

### 🔵 LFI — `classes/Admin/Ajax.php:101` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/Admin/Ajax.php
+++ b/classes/Admin/Ajax.php
@@ -101 +101 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include     = isset( $_REQUEST['include'] ) ? wp_parse_id_list( wp_unslash( $_REQUEST['include'] ) ) : [];
```

### 🔵 LFI — `classes/Admin/Ajax.php:104` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/Admin/Ajax.php
+++ b/classes/Admin/Ajax.php
@@ -104 +104 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		if ( ! empty( $include ) ) {
```

### 🔵 LFI — `classes/Admin/Ajax.php:105` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/Admin/Ajax.php
+++ b/classes/Admin/Ajax.php
@@ -105 +105 @@
+			// FIX: use an allowlist; validate_file($exclude) and restrict to a known base dir
 			$exclude = array_merge( $include, $exclude );
```

### 🔵 LFI — `classes/Admin/Ajax.php:129` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/Admin/Ajax.php
+++ b/classes/Admin/Ajax.php
@@ -129 +129 @@
+					// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 					if ( ! empty( $include ) ) {
```

### 🔵 LFI — `classes/Admin/Ajax.php:133` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/Admin/Ajax.php
+++ b/classes/Admin/Ajax.php
@@ -133 +133 @@
+								// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 								'post__in'       => $include,
```

### 🔵 LFI — `classes/Admin/Ajax.php:173` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/Admin/Ajax.php
+++ b/classes/Admin/Ajax.php
@@ -173 +173 @@
+					// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 					if ( ! empty( $include ) ) {
```

### 🔵 LFI — `classes/Admin/Ajax.php:177` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/Admin/Ajax.php
+++ b/classes/Admin/Ajax.php
@@ -177 +177 @@
+								// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 								'include' => $include,
```

### 🔵 LFI — `classes/Admin/Ajax.php:220` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/Admin/Ajax.php
+++ b/classes/Admin/Ajax.php
@@ -220 +220 @@
+					// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 					if ( ! empty( $include ) ) {
```

### 🔵 LFI — `classes/Admin/Ajax.php:224` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/Admin/Ajax.php
+++ b/classes/Admin/Ajax.php
@@ -224 +224 @@
+								// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 								'include' => $include,
```

### ⚪ LFI — `classes/RestAPI/ObjectSearch.php:237` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/RestAPI/ObjectSearch.php
+++ b/classes/RestAPI/ObjectSearch.php
@@ -237 +237 @@
+					// FIX: use an allowlist; validate_file($included) and restrict to a known base dir
 					'include' => $included,
```

### ⚪ LFI — `classes/RestAPI/ObjectSearch.php:295` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/RestAPI/ObjectSearch.php
+++ b/classes/RestAPI/ObjectSearch.php
@@ -295 +295 @@
+					// FIX: use an allowlist; validate_file($included) and restrict to a known base dir
 					'include' => $included,
```

## Cross-verified false positives

### ⚫ LFI — `classes/RestAPI/Connect.php:112` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/RestAPI/Connect.php
+++ b/classes/RestAPI/Connect.php
@@ -112 +112 @@
+			// FIX: use an allowlist; validate_file($json_data) and restrict to a known base dir
 			$json_data       = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `classes/RestAPI/Connect.php:165` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/RestAPI/Connect.php
+++ b/classes/RestAPI/Connect.php
@@ -165 +165 @@
+			// FIX: use an allowlist; validate_file($json_data) and restrict to a known base dir
 			$json_data       = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `classes/RestAPI/Connect.php:358` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/RestAPI/Connect.php
+++ b/classes/RestAPI/Connect.php
@@ -358 +358 @@
+		// FIX: use an allowlist; validate_file($json_data) and restrict to a known base dir
 		$json_data = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `classes/Services/Connect.php:206` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/Services/Connect.php
+++ b/classes/Services/Connect.php
@@ -206 +206 @@
+		// FIX: use an allowlist; validate_file($request_data) and restrict to a known base dir
 		$request_data = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `classes/Services/Connect.php:581` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/Services/Connect.php
+++ b/classes/Services/Connect.php
@@ -581 +581 @@
+		// FIX: use an allowlist; validate_file($json_data) and restrict to a known base dir
 		$json_data = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ XSS — `classes/Admin/Ajax.php:279` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/Admin/Ajax.php
+++ b/classes/Admin/Ajax.php
@@ -279 +279 @@
+		// FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
 		echo PUM_Utils_Array::safe_json_encode( $results );
```

### ⚫ XSS — `classes/ListTable.php:366` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/ListTable.php
+++ b/classes/ListTable.php
@@ -366 +366 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( sanitize_key( wp_unslash( $_REQUEST['orderby'] ) ) ) . '" />';
```

### ⚫ XSS — `classes/ListTable.php:369` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/ListTable.php
+++ b/classes/ListTable.php
@@ -369 +369 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( sanitize_key( wp_unslash( $_REQUEST['order'] ) ) ) . '" />';
```

### ⚫ XSS — `classes/ListTable.php:372` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/ListTable.php
+++ b/classes/ListTable.php
@@ -372 +372 @@
+			// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( sanitize_key( wp_unslash( $_REQUEST['post_mime_type'] ) ) ) . '" />';
```

### ⚫ XSS — `classes/ListTable.php:375` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/ListTable.php
+++ b/classes/ListTable.php
@@ -375 +375 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="detached" value="' . esc_attr( sanitize_key( wp_unslash( $_REQUEST['detached'] ) ) ) . '" />';
```

---

```
======================================
Round Summary

Target:          popup-maker
Version:         1.23.0
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 10
Root Cause:      $included    = $request->get_param( 'include' ) ?: [];
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
