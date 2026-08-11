# Vulnerability Scan Report — `real-category-library-lite` v4.2.78

- Generated: 2026-08-11 22:39:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `839495ab492c33f090ad87c2209871b89d104e33a193d2d3052266813a6d18af`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 CONTENT_DELETE — `inc/rest/Term.php:84` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_delete_term`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_delete_term with no sanitizer/guard on the path. Dataflow: CONTENT_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_term

**Suggested fix (diff):**

```diff
--- a/inc/rest/Term.php
+++ b/inc/rest/Term.php
@@ -84 +84 @@
+        // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
         $delete = \wp_delete_term($id, $taxonomy);
```

---

```
======================================
Round Summary

Target:          real-category-library-lite
Version:         4.2.78
Finding:         content_delete via wp_delete_term
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $delete = \wp_delete_term($id, $taxonomy);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
