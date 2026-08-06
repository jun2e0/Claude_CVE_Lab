# Vulnerability Scan Report — `gravity-forms-no-captcha-recaptcha` v1.0.7

- Generated: 2026-08-06 06:50:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `73339265206471600c4b71258e79bff3f3bdbee3e640faa94c50eb3ade360a45`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `public/class-gf-no-captcha-recaptcha-public.php:280` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/class-gf-no-captcha-recaptcha-public.php
+++ b/public/class-gf-no-captcha-recaptcha-public.php
@@ -280 +280 @@
+// FIX: use an allowlist; validate_file($json_response) and restrict to a known base dir
 $json_response      = file_get_contents( $verify_url );
```

---

```
======================================
Round Summary

Target:          gravity-forms-no-captcha-recaptcha
Version:         1.0.7
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $json_response      = file_get_contents( $verify_url );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
