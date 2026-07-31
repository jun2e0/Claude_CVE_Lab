# Vulnerability Scan Report — `admin-menu-editor` v1.15.1

- Generated: 2026-07-31 05:53:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9b65b873d2760025087f5b7193fcc8de846ca328c288cac3bb7c10019cb21d77`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 5 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 RCE — `includes/ajax-wrapper-v2/src/Action.php:194` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/ajax-wrapper-v2/src/Action.php
+++ b/includes/ajax-wrapper-v2/src/Action.php
@@ -194 +194 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $inputParams ) + allowlist
 			$inputParams = call_user_func($this->customParamParser, $rawParams);
```

### 🔵 XSS — `includes/menu-editor-core.php:2945` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print_r, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/menu-editor-core.php
+++ b/includes/menu-editor-core.php
@@ -2945 +2945 @@
+					// FIX: esc_html( $debugData )   /* or esc_attr / wp_kses_post depending on context */
 					$debugData .= "Used POST data:\n" . print_r($this->post, true) . "\n\n";
```

### 🔵 XSS — `includes/menu-editor-core.php:2946` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print_r, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/menu-editor-core.php
+++ b/includes/menu-editor-core.php
@@ -2946 +2946 @@
+					// FIX: esc_html( $debugData )   /* or esc_attr / wp_kses_post depending on context */
 					$debugData .= "Original POST:\n"  . print_r($this->originalPost, true) . "\n\n";
```

### 🔵 XSS — `includes/menu-editor-core.php:2947` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print_r, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/menu-editor-core.php
+++ b/includes/menu-editor-core.php
@@ -2947 +2947 @@
+					// FIX: esc_html( $debugData )   /* or esc_attr / wp_kses_post depending on context */
 					$debugData .= "\$_POST global:\n" . print_r($_POST, true);
```

## Cross-verified false positives

### ⚫ RCE — `includes/ajax-wrapper-v2/src/Action.php:209` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/ajax-wrapper-v2/src/Action.php
+++ b/includes/ajax-wrapper-v2/src/Action.php
@@ -209 +209 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 $value = call_user_func($parser, $value);
```

---

```
======================================
Round Summary

Target:          admin-menu-editor
Version:         1.15.1
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      $inputParams = call_user_func($this->customParamParser, $rawParams);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
