# Vulnerability Scan Report — `aisentic` v1.1.4

- Generated: 2026-09-16 04:13:58Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ef6994e68df08cd5140fed27daa71c6b7b665af7aed0b527edc8995e46dde6bd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `core/Api/Controllers/Chat_Controller.php:748` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/Api/Controllers/Chat_Controller.php
+++ b/core/Api/Controllers/Chat_Controller.php
@@ -748 +748 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo 'data: ' . wp_json_encode(
```

---

```
======================================
Round Summary

Target:          aisentic
Version:         1.1.4
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo 'data: ' . wp_json_encode(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
