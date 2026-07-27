# Vulnerability Scan Report — `platnosci-online-blue-media` v5.0.0

- Generated: 2026-07-27 04:47:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9d32aab9fc8ef257e5ba41303a3d31527b81e6bc03c1e19b74628aaafdd69260`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `src/Utilities/Test_Connection/Transaction_Testing_Controller.php:69` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/Utilities/Test_Connection/Transaction_Testing_Controller.php
+++ b/src/Utilities/Test_Connection/Transaction_Testing_Controller.php
@@ -69 +69 @@
+					// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 					print_r( $_POST, true )
```

### 🟠 XSS — `src/Utilities/Test_Connection/Transaction_Testing_Controller.php:122` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/Utilities/Test_Connection/Transaction_Testing_Controller.php
+++ b/src/Utilities/Test_Connection/Transaction_Testing_Controller.php
@@ -122 +122 @@
+					// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 					print_r( $_POST, true )
```

### 🔵 XSS — `src/Utilities/Test_Connection/Async_Request.php:165` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print_r, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Utilities/Test_Connection/Async_Request.php
+++ b/src/Utilities/Test_Connection/Async_Request.php
@@ -165 +165 @@
+					// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 					print_r( $_POST, true )
```

## Cross-verified false positives

### ⚫ XSS — `src/Domain/Service/Custom_Styles/Css_Editor.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Domain/Service/Custom_Styles/Css_Editor.php
+++ b/src/Domain/Service/Custom_Styles/Css_Editor.php
@@ -72 +72 @@
+		// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<textarea name=\"$id\" id=\"$id\" style=\"width:100%; height:500px;\">" . esc_textarea( $content ) . "</textarea>";
```

---

```
======================================
Round Summary

Target:          platnosci-online-blue-media
Version:         5.0.0
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      print_r( $_POST, true )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
