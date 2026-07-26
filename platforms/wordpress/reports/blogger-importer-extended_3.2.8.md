# Vulnerability Scan Report — `blogger-importer-extended` v3.2.8

- Generated: 2026-07-26 06:38:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `defaa68c8e8cb6a2a2bc1cc336240a9963b4da8726f95f208936788a169b4dd8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `bootstrap.php:705` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/bootstrap.php
+++ b/bootstrap.php
@@ -705 +705 @@
+// FIX: wp_http_validate_url( $body ) + host allowlist before the request
 $body = wp_remote_retrieve_body(wp_remote_get($request, array('timeout' => 15)));
```

## Cross-verified false positives

### ⚫ XSS — `bootstrap.php:391` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bootstrap.php
+++ b/bootstrap.php
@@ -391 +391 @@
+			// FIX: esc_html( $_GET['bid'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo 'BlogggerBlogIdField.val("'.sanitize_text_field($_GET['bid']).'"); checkBlogggerBlogId()';
```

---

```
======================================
Round Summary

Target:          blogger-importer-extended
Version:         3.2.8
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $body = wp_remote_retrieve_body(wp_remote_get($request, array('timeout' => 15)))
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
