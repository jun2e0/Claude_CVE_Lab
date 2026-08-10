# Vulnerability Scan Report — `sem-author-image` v4.9.3

- Generated: 2026-08-10 11:27:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `62786af2b7e03dc234d0a074826caafc8192f335a0de889235e1ef28d95f017a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `sem-author-image-admin.php:241` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/sem-author-image-admin.php
+++ b/sem-author-image-admin.php
@@ -241 +241 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					move_uploaded_file($tmp_name, $new_name);
```

---

```
======================================
Round Summary

Target:          sem-author-image
Version:         4.9.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
