# Vulnerability Scan Report — `post-expirator` v4.10.3

- Generated: 2026-07-28 12:54:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6f93993c90a8a65ab1944e6f3deb37ea1fdfa99e27c981daf472bcd8d00d98e4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `src/Views/menu-debug-log.php:97` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Views/menu-debug-log.php
+++ b/src/Views/menu-debug-log.php
@@ -97 +97 @@
+// FIX: esc_html( $triggerActivatedOnly )   /* or esc_attr / wp_kses_post depending on context */
 echo '<label class="pp-checkbox-label"><input type="checkbox" name="trigger_activated_only" value="1" ' . ($triggerActivatedOnly ? 'checked' : '') . ' onchange="this.form.submit()"> ' . esc_html__('Show only requests with trigger activated', 'post-expirator') . '</label>';
```

---

```
======================================
Round Summary

Target:          post-expirator
Version:         4.10.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
