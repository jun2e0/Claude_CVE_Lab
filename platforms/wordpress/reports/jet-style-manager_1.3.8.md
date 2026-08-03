# Vulnerability Scan Report — `jet-style-manager` v1.3.8

- Generated: 2026-08-03 00:06:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8f39785e1df4f552567232bd3ff94f060cd5fc9bec977e843f5aa03c7db88589`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ SQLI — `includes/elementor/skins.php:229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/elementor/skins.php
+++ b/includes/elementor/skins.php
@@ -229 +229 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $skins )   /* never interpolate raw */
 $skins = Plugin::instance()->db->query( array(
```

---

```
======================================
Round Summary

Target:          jet-style-manager
Version:         1.3.8
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
