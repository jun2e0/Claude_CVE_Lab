# Vulnerability Scan Report — `addonify-quick-view` v2.0.6

- Generated: 2026-07-26 10:08:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bc77767caf95490248d76bb11e9305a6eec6532fe99e842ed4ead53db1acb8c9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `includes/class-addonify-quick-view-rest-api.php:311` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-addonify-quick-view-rest-api.php
+++ b/includes/class-addonify-quick-view-rest-api.php
@@ -311 +311 @@
+			// FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
 			$file_contents = file_get_contents( $_FILES['addonify-quick-view-settings-backup']['tmp_name'] ); //phpcs:ignore
```

### 🟣 BROKEN_ACCESS_CONTROL — `public/class-addonify-quick-view-public.php:171` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:get_quick_view_contents`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler quick_view_contents_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['addonify_quick_view_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          addonify-quick-view
Version:         2.0.6
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $file_contents = file_get_contents( $_FILES['addonify-quick-view-settings-backup
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
