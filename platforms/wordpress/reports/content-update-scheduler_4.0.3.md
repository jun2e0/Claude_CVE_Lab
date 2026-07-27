# Vulnerability Scan Report — `content-update-scheduler` v4.0.3

- Generated: 2026-07-27 06:49:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `aa3e6524993b9996b17a4831579502729e6a46d675f8f12de70d90a05fe8ab49`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `includes/Admin/ScheduledRepublicationsPage.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/ScheduledRepublicationsPage.php
+++ b/includes/Admin/ScheduledRepublicationsPage.php
@@ -31 +31 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<input type="hidden" name="page" value="' . esc_attr(isset($_REQUEST['page']) ? sanitize_key(wp_unslash($_REQUEST['page'])) : '') . '">'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

---

```
======================================
Round Summary

Target:          content-update-scheduler
Version:         4.0.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
