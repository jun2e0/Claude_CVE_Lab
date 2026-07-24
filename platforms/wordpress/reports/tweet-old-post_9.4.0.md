# Vulnerability Scan Report — `tweet-old-post` v9.4.0

- Generated: 2026-07-24 07:18:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dbe5780e2c61cb1134b06350fb8149c5b5e3cfefde50c2e20178f0e2f1eee2eb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/admin/notices/class-rop-admin-notices-helpers.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/notices/class-rop-admin-notices-helpers.php
+++ b/includes/admin/notices/class-rop-admin-notices-helpers.php
@@ -62 +62 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 			wp_redirect( $_SERVER['HTTP_REFERER'] );
```

---

```
======================================
Round Summary

Target:          tweet-old-post
Version:         9.4.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
