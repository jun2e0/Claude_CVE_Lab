# Vulnerability Scan Report — `auto-post-io` v2.1.0

- Generated: 2026-09-17 23:10:17Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fd3d2e9088a5e3cbfe0ab73ada92e9643b12a58be55f3a4d73ab7194ce510b42`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ CONTENT_DELETE — `includes/api/endpoints/unpublish.php:64` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/api/endpoints/unpublish.php
+++ b/includes/api/endpoints/unpublish.php
@@ -64 +64 @@
+    // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
     $result = wp_trash_post($post_id);
```

---

```
======================================
Round Summary

Target:          auto-post-io
Version:         2.1.0
Finding:         content_delete via wp_delete_post
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $result = wp_trash_post($post_id);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
