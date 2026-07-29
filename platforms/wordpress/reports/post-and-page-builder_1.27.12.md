# Vulnerability Scan Report — `post-and-page-builder` v1.27.12

- Generated: 2026-07-29 02:27:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1aed0ae71524f1bb5941aad61c16ecf40f959832de9875b5259ee4c148c94cc4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `controls/class-boldgrid-controls-page-title.php:160` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controls/class-boldgrid-controls-page-title.php
+++ b/controls/class-boldgrid-controls-page-title.php
@@ -160 +160 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo <<<HTML
```

### 🟡 SSRF — `includes/class-boldgrid-editor-ajax.php:407` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-boldgrid-editor-ajax.php
+++ b/includes/class-boldgrid-editor-ajax.php
@@ -407 +407 @@
+// FIX: wp_http_validate_url( $api_response ) + host allowlist before the request
 $api_response = wp_remote_get( $endpoint, array(
```

---

```
======================================
Round Summary

Target:          post-and-page-builder
Version:         1.27.12
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo <<<HTML
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
