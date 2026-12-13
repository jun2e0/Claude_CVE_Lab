# Vulnerability Scan Report — `fullestop-lock-down-admin` v1.2

- Generated: 2026-12-13 10:11:34Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `385705a6828f2cde666fb2497c68a520efa52ad5a499546faf5103e7077f3831`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `include/fullestop_lock_down_options.php:70` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/fullestop_lock_down_options.php
+++ b/include/fullestop_lock_down_options.php
@@ -70 +70 @@
+// FIX: esc_html( $fullestop_login_name )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" name="fullestop_login_name" value="<?php if(isset($fullestop_login_name)) echo $fullestop_login_name; ?>" /></b><span style="color:red;"><?php if(isset($fullestop_error)){ echo $fullestop_error; }else if($fullestop_disable){ echo $fullestop_disable; } ?></span>
```

---

```
======================================
Round Summary

Target:          fullestop-lock-down-admin
Version:         1.2
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <input type="text" name="fullestop_login_name" value="<?php if(isset($fullestop_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
