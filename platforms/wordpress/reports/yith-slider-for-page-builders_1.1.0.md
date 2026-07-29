# Vulnerability Scan Report — `yith-slider-for-page-builders` v1.1.0

- Generated: 2026-07-29 02:22:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0e3925da10c20f0fe362876cafe4e4b2f638e0bc4af2d5109ea6b4195e2c3945`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ DESERIALIZE — `include/sliders.php:1240` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/sliders.php
+++ b/include/sliders.php
@@ -1240 +1240 @@
+// FIX: json_decode($new_post_id) OR unserialize($new_post_id, ['allowed_classes' => false])
 update_post_meta( $new_post_id, $meta_key, maybe_unserialize( $meta_value ) );
```

---

```
======================================
Round Summary

Target:          yith-slider-for-page-builders
Version:         1.1.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
