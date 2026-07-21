# Vulnerability Scan Report — `duplicator-post-page` v1.2.43

- Generated: 2026-07-18 13:48:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0f929d1fa6488f021a4a9b387379490556720f5d97a92b94369a60a38ff7b999`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/Hooks.php:61` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Hooks.php
+++ b/includes/Hooks.php
@@ -61 +61 @@
+// FIX: json_decode($new_post_id) OR unserialize($new_post_id, ['allowed_classes' => false])
 add_post_meta( $new_post_id, $meta_key, maybe_unserialize( Duplicator_Post_Page_Helper::recursively_slash_strings( $meta_value ) ) );
```

---

```
======================================
Round Summary

Target:          duplicator-post-page
Version:         1.2.43
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      add_post_meta( $new_post_id, $meta_key, maybe_unserialize( Duplicator_Post_Page_
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
