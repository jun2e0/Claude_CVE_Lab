# Vulnerability Scan Report — `wp-quick-post-duplicator` v2.2

- Generated: 2026-08-18 07:09:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d496e03378f0351996993d32a1c11de7180237f58a8a14c2c30853392a76cae4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ DESERIALIZE — `wp-quick-post-duplicator.php:175` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-quick-post-duplicator.php
+++ b/wp-quick-post-duplicator.php
@@ -175 +175 @@
+// FIX: json_decode($meta_info) OR unserialize($meta_info, ['allowed_classes' => false])
 maybe_unserialize( $meta_info->meta_value )
```

---

```
======================================
Round Summary

Target:          wp-quick-post-duplicator
Version:         2.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
