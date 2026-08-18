# Vulnerability Scan Report — `user-spam-remover` v1.1

- Generated: 2026-08-18 02:30:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `27eb79a42beb44e6e02da8dbb06f70c0aee420c4f9afb99969c5a6813e16cd07`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `user-spam-remover.php:255` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/user-spam-remover.php
+++ b/user-spam-remover.php
@@ -255 +255 @@
+  // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
   <form method="post" action="<?php echo htmlspecialchars($_SERVER['REQUEST_URI']); ?>" style="float: right; width: 22em; overflow: hidden;"><input type="hidden" name="<?php echo $removeNowBool; ?>" value="1" />
```

---

```
======================================
Round Summary

Target:          user-spam-remover
Version:         1.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
