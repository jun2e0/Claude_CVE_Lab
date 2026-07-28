# Vulnerability Scan Report — `fullworks-anti-spam` v3.0.1

- Generated: 2026-07-28 08:29:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4438fb0ae39aaff5b7c6826c5ceb19b2c0cc3c1ab683c62fc981bd455e1996fc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `admin/class-admin.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/class-admin.php
+++ b/admin/class-admin.php
@@ -182 +182 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $movefile = wp_handle_upload( $uploadedfile, $upload_overrides );
```

---

```
======================================
Round Summary

Target:          fullworks-anti-spam
Version:         3.0.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
