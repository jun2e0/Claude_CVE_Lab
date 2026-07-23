# Vulnerability Scan Report — `user-role-editor` v4.65

- Generated: 2026-07-23 00:32:50Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `2765bee200d439a5001bf7f4556c7753e488f2052ea2eb30307168d185ea14ed`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/classes/role-view.php:160` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/classes/role-view.php
+++ b/includes/classes/role-view.php
@@ -160 +160 @@
+        // FIX: esc_html( $current_role )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="user_role" id="ure_role" value="<?php echo $current_role;?>" />
```

## Cross-verified false positives

### ⚫ XSS — `includes/classes/role-view.php:192` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/role-view.php
+++ b/includes/classes/role-view.php
@@ -192 +192 @@
+  // FIX: esc_html( $current_role )   /* or esc_attr / wp_kses_post depending on context */
   var ure_current_role = <?php echo json_encode( $current_role ); ?>;
```

---

```
======================================
Round Summary

Target:          user-role-editor
Version:         4.65
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      <input type="hidden" name="user_role" id="ure_role" value="<?php echo $current_r
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
