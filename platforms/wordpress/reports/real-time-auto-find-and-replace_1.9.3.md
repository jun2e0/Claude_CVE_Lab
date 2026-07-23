# Vulnerability Scan Report — `real-time-auto-find-and-replace` v1.9.3

- Generated: 2026-07-23 08:09:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `19c2a3ae93f7992f66f5a6844700a4a93f97db625b773e3d941d3ba57dfe0a50`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `core/actions/RTAFAR_CustomAjax.php:160` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/core/actions/RTAFAR_CustomAjax.php
+++ b/core/actions/RTAFAR_CustomAjax.php
@@ -160 +160 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 $result = call_user_func( $callable, $data );
```

### 🔵 XSS — `core/actions/RTAFAR_RegisterMenu.php:252` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/actions/RTAFAR_RegisterMenu.php
+++ b/core/actions/RTAFAR_RegisterMenu.php
@@ -252 +252 @@
+				// FIX: esc_html( $AddNewRule )   /* or esc_attr / wp_kses_post depending on context */
 				echo $AddNewRule->generate_page( array_merge_recursive( $page_info, array( 'default_settings' => array() ) ), $option );
```

## Cross-verified false positives

### ⚫ XSS — `core/admin/options/pages/AllMaskingRules.php:54` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/options/pages/AllMaskingRules.php
+++ b/core/admin/options/pages/AllMaskingRules.php
@@ -54 +54 @@
+		// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<form id="plugins-filter" method="get"><input type="hidden" name="page" value="' . \esc_attr( $page ) . '" />';
```

---

```
======================================
Round Summary

Target:          real-time-auto-find-and-replace
Version:         1.9.3
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $result = call_user_func( $callable, $data );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
