# Vulnerability Scan Report — `tasty-recipes-lite` v1.2.6

- Generated: 2026-07-29 04:02:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `876d3f2ffc229b07f8d4cb356bc5344b9ab0f01f74e6f8b51ff0660e4a9bf783`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟠 RCE — `inc/class-utils.php:549` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/inc/class-utils.php
+++ b/inc/class-utils.php
@@ -549 +549 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitize ) + allowlist
 		return function_exists( $sanitize ) ? call_user_func( $sanitize, $value ) : $value;
```

### 🟡 XSS — `inc/designs/class-template.php:434` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/designs/class-template.php
+++ b/inc/designs/class-template.php
@@ -434 +434 @@
+// FIX: esc_html( $ret )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'tasty_recipes_recipe_card_output', $ret, 'admin', compact( 'recipe' ) );
```

### 🟢 RCE — `inc/class-utils.php:344` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $item)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/inc/class-utils.php
+++ b/inc/class-utils.php
@@ -344 +344 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitize_callback ) + allowlist
 return call_user_func( $sanitize_callback, $item );
```

---

```
======================================
Round Summary

Target:          tasty-recipes-lite
Version:         1.2.6
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      return function_exists( $sanitize ) ? call_user_func( $sanitize, $value ) : $val
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
