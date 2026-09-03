# Vulnerability Scan Report — `country-code-field-for-elementor-form` v1.7.4

- Generated: 2026-09-03 22:25:06Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2cc27a3ee8e765c3c0db11a5bf208e6ba6fc0fd008a56b9084551fe9bcf7c59e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 SSRF — `admin/feedback/ccfef-users-feedback.php:234` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/feedback/ccfef-users-feedback.php
+++ b/admin/feedback/ccfef-users-feedback.php
@@ -234 +234 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response           = wp_remote_post(
```

---

```
======================================
Round Summary

Target:          country-code-field-for-elementor-form
Version:         1.7.4
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $response           = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
