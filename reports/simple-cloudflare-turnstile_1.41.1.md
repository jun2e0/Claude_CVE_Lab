# Vulnerability Scan Report — `simple-cloudflare-turnstile` v1.41.1

- Generated: 2026-07-17 08:22:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0f5e9749fead68adf984c043b6821bacad08e5c10067cfeccf8cd084d9e3f718`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `inc/failsafe.php:86` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/failsafe.php
+++ b/inc/failsafe.php
@@ -86 +86 @@
+// FIX: wp_http_validate_url( $recaptcha_verify ) + host allowlist before the request
 $recaptcha_verify = wp_remote_post('https://www.google.com/recaptcha/api/siteverify', $recaptcha_req);
```

### 🟡 SSRF — `inc/turnstile.php:236` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/turnstile.php
+++ b/inc/turnstile.php
@@ -236 +236 @@
+// FIX: wp_http_validate_url( $verify ) + host allowlist before the request
 $verify = wp_remote_post('https://challenges.cloudflare.com/turnstile/v0/siteverify', $headers);
```

### 🔵 LFI — `inc/admin/export-import.php:87` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/export-import.php
+++ b/inc/admin/export-import.php
@@ -87 +87 @@
+    // FIX: use an allowlist; validate_file($contents) and restrict to a known base dir
     $contents = file_get_contents($file['tmp_name']);
```

---

```
======================================
Round Summary

Target:          simple-cloudflare-turnstile
Version:         1.41.1
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $recaptcha_verify = wp_remote_post('https://www.google.com/recaptcha/api/sitever
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
