# Vulnerability Scan Report — `conditional-fields-for-elementor-form` v1.7.6

- Generated: 2026-08-12 04:47:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4fabf7bdb318c25dfe5e7a9f7f63e207273db6aabaa6599f0be819de981c3dda`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 SSRF — `admin/feedback/admin-feedback-form.php:301` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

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
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $response          = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
