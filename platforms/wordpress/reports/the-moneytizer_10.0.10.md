# Vulnerability Scan Report — `the-moneytizer` v10.0.10

- Generated: 2026-08-07 09:54:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3eec2e5c7751f8fe37ac46c834405e3b7ebfe258cdd18d322518726df5103ed2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### ⚪ SSRF — `core/core_util.php:120` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/core_util.php
+++ b/core/core_util.php
@@ -120 +120 @@
+    // FIX: wp_http_validate_url( $response ) + host allowlist before the request
     $response = wp_remote_post($url, array(
```

### ⚪ SSRF — `core/core_util.php:148` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/core_util.php
+++ b/core/core_util.php
@@ -148 +148 @@
+    // FIX: wp_http_validate_url( $url ) + host allowlist before the request
     return wp_remote_get($url);
```

### 🔶 XSS — `themoneytizer.php:116` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `core/core_ajax.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/core_ajax.php
+++ b/core/core_ajax.php
@@ -14 +14 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($url, array(
```

### ⚫ SSRF — `core/core_cmp.php:442` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/core_cmp.php
+++ b/core/core_cmp.php
@@ -442 +442 @@
+// FIX: wp_http_validate_url( $res ) + host allowlist before the request
 $res = wp_remote_get( 'https://www.themoneytizer.com/cmp.php?lang=' . rawurlencode( $lang ) );
```

---

```
======================================
Round Summary

Target:          the-moneytizer
Version:         10.0.10
Finding:         ssrf via wp_remote
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 2
Root Cause:      $response = wp_remote_post($url, array(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
