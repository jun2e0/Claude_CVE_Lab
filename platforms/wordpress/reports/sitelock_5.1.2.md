# Vulnerability Scan Report — `sitelock` v5.1.2

- Generated: 2026-07-17 13:37:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c410222bd08a621876a213988ece134ac1cf2e788f0bca6d46517b8a089c61bf`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `pages/2fa-verify-template.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/2fa-verify-template.php
+++ b/pages/2fa-verify-template.php
@@ -38 +38 @@
+                // FIX: esc_html( $sitelock_verify_action_url )   /* or esc_attr / wp_kses_post depending on context */
                 <form id="sitelock-2fa-form" action="<?php echo esc_url($sitelock_verify_action_url); ?>" method="post" novalidate>
```

---

```
======================================
Round Summary

Target:          sitelock
Version:         5.1.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/failed.json updated
Next Step:       no candidates; move on
======================================
```
