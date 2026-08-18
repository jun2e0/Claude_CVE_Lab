# Vulnerability Scan Report — `podamibe-custom-user-gravatar` v1.0.8

- Generated: 2026-08-18 10:53:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fe44f7388f7d6551635e330401085e8e8c07f3d144296a99d38fe8cb9f7989de`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `pod-custom-user-gravatar.php:129` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pod-custom-user-gravatar.php
+++ b/pod-custom-user-gravatar.php
@@ -129 +129 @@
+// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 <input name="pcg_custom_gravatar" id="pcg-custom-gravatar" value="<?php echo get_user_meta( $user->ID, "pcg_custom_gravatar", true ); ?>" type="hidden" />
```

---

```
======================================
Round Summary

Target:          podamibe-custom-user-gravatar
Version:         1.0.8
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <input name="pcg_custom_gravatar" id="pcg-custom-gravatar" value="<?php echo get
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
