# Vulnerability Scan Report — `button` v1.1.32

- Generated: 2026-08-30 12:48:43Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `199f012d22d3ffcbdfa8905a265a2bb1f884078c39e38fed6b3bec7bf298e491`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ DESERIALIZE — `inc/duplicate.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/duplicate.php
+++ b/inc/duplicate.php
@@ -58 +58 @@
+// FIX: json_decode($button_data) OR unserialize($button_data, ['allowed_classes' => false])
 $button_data = unserialize(get_post_meta($post_id,'button_custom_setting_'.$post_id, true));
```

---

```
======================================
Round Summary

Target:          button
Version:         1.1.32
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
