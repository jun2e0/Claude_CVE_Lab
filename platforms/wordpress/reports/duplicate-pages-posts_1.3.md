# Vulnerability Scan Report — `duplicate-pages-posts` v1.3

- Generated: 2026-08-06 05:14:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `25f4eeea157498285645d7e5d223d9de584382566687af242c89006510fc47d4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ DESERIALIZE — `duplicate-pages-posts.php:168` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/duplicate-pages-posts.php
+++ b/duplicate-pages-posts.php
@@ -168 +168 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = @unserialize($value2);
```

---

```
======================================
Round Summary

Target:          duplicate-pages-posts
Version:         1.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
