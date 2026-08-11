# Vulnerability Scan Report — `post-cloner` v1.0.0

- Generated: 2026-08-11 01:01:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1fde40bddf1d40967e0eb5e66c14f5f7ffb0594f8d7808bd30e30e9e841d7fc5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ DESERIALIZE — `wp-post-cloner.php:232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-post-cloner.php
+++ b/wp-post-cloner.php
@@ -232 +232 @@
+// FIX: json_decode($new_post) OR unserialize($new_post, ['allowed_classes' => false])
 update_post_meta( $new_post, $meta_data,  unserialize( $meta_text ) );
```

---

```
======================================
Round Summary

Target:          post-cloner
Version:         1.0.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
