# Vulnerability Scan Report — `advanced-woo-labels` v2.50

- Generated: 2026-09-01 00:40:12Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e55e73c0aa5d8ebc95af315eff135341eb9fbe8652889d420a8923ac766c1a29`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `includes/admin/class-awl-admin-notices.php:142` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-awl-admin-notices.php
+++ b/includes/admin/class-awl-admin-notices.php
@@ -142 +142 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'awl_hide_int_notices', $option, false );
```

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
Version:         2.50
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      update_option( 'awl_hide_int_notices', $option, false );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
