# Vulnerability Scan Report — `sk-wp-admin-login-captcha` v1.0.5

- Generated: 2026-08-28 13:04:06Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d60b454a4d97771be273be63317f7a8104c0dc410fdb96a3eeb750e5c877a843`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `public/includes/class-skwpalc-captcha.php:138` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/includes/class-skwpalc-captcha.php
+++ b/public/includes/class-skwpalc-captcha.php
@@ -138 +138 @@
+// FIX: use an allowlist; validate_file($google_captcha_response) and restrict to a known base dir
 $google_captcha_response = file_get_contents($url);
```

---

```
======================================
Round Summary

Target:          sk-wp-admin-login-captcha
Version:         1.0.5
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $google_captcha_response = file_get_contents($url);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
