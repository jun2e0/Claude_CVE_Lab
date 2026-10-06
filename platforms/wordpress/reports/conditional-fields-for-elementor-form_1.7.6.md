# Vulnerability Scan Report — `conditional-fields-for-elementor-form` v1.7.6

- Generated: 2026-10-06 22:38:01Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fe453c30b3976508264b1cc553a384ae6117643acdfcaa135ee702b72dd3d61f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ SSRF — `admin/feedback/admin-feedback-form.php:301` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/feedback/admin-feedback-form.php
+++ b/admin/feedback/admin-feedback-form.php
@@ -301 +301 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response          = wp_remote_post(
```

---

```
======================================
Round Summary

Target:          conditional-fields-for-elementor-form
Version:         1.7.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
