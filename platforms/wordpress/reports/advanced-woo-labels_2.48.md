# Vulnerability Scan Report — `advanced-woo-labels` v2.48

- Generated: 2026-07-24 06:42:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4e58b792dee89c0f1f40c533416d1a43e65e1ade91938b95222d3b2a2101d385`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/class-awl-taxonomy.php:184` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-awl-taxonomy.php
+++ b/includes/class-awl-taxonomy.php
@@ -184 +184 @@
+// FIX: esc_html( $label_value )   /* or esc_attr / wp_kses_post depending on context */
 echo $label_value;
```

### 🔵 RCE — `includes/admin/class-awl-admin-ajax.php:170` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-awl-admin-ajax.php
+++ b/includes/admin/class-awl-admin-ajax.php
@@ -170 +170 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $values_arr ) + allowlist
             $values_arr = call_user_func_array( $callback, $callback_params );
```

---

```
======================================
Round Summary

Target:          advanced-woo-labels
Version:         2.48
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo $label_value;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
