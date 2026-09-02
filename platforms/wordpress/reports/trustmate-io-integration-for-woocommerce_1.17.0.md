# Vulnerability Scan Report — `trustmate-io-integration-for-woocommerce` v1.17.0

- Generated: 2026-09-02 23:10:26Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5766dc168341e19e6ebb74d63e28d412da18d896b57182c778c4e8cc4831b2ef`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `trustmate-plugin.php:452` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/trustmate-plugin.php
+++ b/trustmate-plugin.php
@@ -452 +452 @@
+    // FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
     echo "<meta name='csrf-token' content='$nonce'>";
```

---

```
======================================
Round Summary

Target:          trustmate-io-integration-for-woocommerce
Version:         1.17.0
Finding:         xss via echo
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo "<meta name='csrf-token' content='$nonce'>";
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
