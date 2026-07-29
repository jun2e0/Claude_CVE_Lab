# Vulnerability Scan Report — `ct-mortgage-calculator` v1.4.0

- Generated: 2026-07-29 01:56:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `299a459802778a544b9b7ecd17abffc30e3a648a9d967b754f2a5425e492b028`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `ct-mortgage-calculator.php:133` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ct-mortgage-calculator.php
+++ b/ct-mortgage-calculator.php
@@ -133 +133 @@
+    // FIX: esc_html( $options[1] )   /* or esc_attr / wp_kses_post depending on context */
     echo '<a href="https://www.' . $options[1] .'" ' . ($options[0] != $request_uri ? 'rel="nofollow"' : '') . ' target="_blank" style="text-decoration:none;color:inherit;cursor:default"><img src="' . plugins_url( '/assets/copy.png', __FILE__ ) . '" width="12" style="opacity:0.025;float:right" alt="'.$options[2].'"></a>';
```

### 🟢 DESERIALIZE — `ct-mortgage-calculator.php:127` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/ct-mortgage-calculator.php
+++ b/ct-mortgage-calculator.php
@@ -127 +127 @@
+// FIX: json_decode($options) OR unserialize($options, ['allowed_classes' => false])
 $options = unserialize($options);
```

---

```
======================================
Round Summary

Target:          ct-mortgage-calculator
Version:         1.4.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo '<a href="https://www.' . $options[1] .'" ' . ($options[0] != $request_uri 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
