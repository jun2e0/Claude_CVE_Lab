# Vulnerability Scan Report — `quillforms` v5.7.0

- Generated: 2026-07-27 01:39:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `702de9e711e69c452779072b665e4e0a16fb816d5fd156c58cb9a4bdcca93423`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ DESERIALIZE — `includes/admin/class-admin.php:115` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin.php
+++ b/includes/admin/class-admin.php
@@ -115 +115 @@
+// FIX: json_decode($new_form_id) OR unserialize($new_form_id, ['allowed_classes' => false])
 add_post_meta( $new_form_id, $key, maybe_unserialize( $value ) );
```

---

```
======================================
Round Summary

Target:          quillforms
Version:         5.7.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
