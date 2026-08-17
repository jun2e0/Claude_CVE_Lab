# Vulnerability Scan Report — `user-specific-content` v1.0.6

- Generated: 2026-08-17 06:56:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0fb7d12c0b9385f31468200eefb756702f11ebd8cae0b186983a6a4abf87a837`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `User-Specific-Content.php:291` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/User-Specific-Content.php
+++ b/User-Specific-Content.php
@@ -291 +291 @@
+// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 echo '<textarea rows="3" cols="70" name="U_S_C_message" id="U_S_C_message">'.get_post_meta($post->ID, 'U_S_C_message',true).'</textarea>
```

---

```
======================================
Round Summary

Target:          user-specific-content
Version:         1.0.6
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo '<textarea rows="3" cols="70" name="U_S_C_message" id="U_S_C_message">'.get
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
