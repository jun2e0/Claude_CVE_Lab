# Vulnerability Scan Report — `goftino` v1.8

- Generated: 2026-07-27 06:44:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a323674d503f0641d0d218854dc6c5c1a6e127e01d0c81136dca61f4b9244851`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `goftino.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-admin-post:wp_save_goftino`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-admin-post handler wp_save_goftino() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['goftino_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `goftino.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/goftino.php
+++ b/goftino.php
@@ -94 +94 @@
+    // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
     wp_redirect($_SERVER['HTTP_REFERER']);
```

---

```
======================================
Round Summary

Target:          goftino
Version:         1.8
Finding:         broken_access_control via unauth-admin-post:wp_save_goftino
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_save_goftino -> wp_save_goftino()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
