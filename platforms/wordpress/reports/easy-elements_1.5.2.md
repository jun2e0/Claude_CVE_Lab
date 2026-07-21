# Vulnerability Scan Report — `easy-elements` v1.5.2

- Generated: 2026-07-17 11:41:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4db5e512cd1d37a4c3d9fa4c3f87032c1df54ee7670c6e03a7229b883ac67370`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/Extensions/Duplicator/EasyelDuplicator.php:138` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Extensions/Duplicator/EasyelDuplicator.php
+++ b/includes/Extensions/Duplicator/EasyelDuplicator.php
@@ -138 +138 @@
+// FIX: json_decode($new_post_id) OR unserialize($new_post_id, ['allowed_classes' => false])
 add_post_meta($new_post_id, $key, wp_slash(maybe_unserialize($value)));
```

---

```
======================================
Round Summary

Target:          easy-elements
Version:         1.5.2
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      add_post_meta($new_post_id, $key, wp_slash(maybe_unserialize($value)));
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
