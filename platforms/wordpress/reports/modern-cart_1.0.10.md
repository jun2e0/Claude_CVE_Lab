# Vulnerability Scan Report — `modern-cart` v1.0.10

- Generated: 2026-07-23 03:22:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f1f001650b584a38b11d6b43f889c27965a50dc9dc71764732aa14376c78fab9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/slide-out-ajax.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:moderncart_apply_coupon`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler apply_coupon() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['moderncart_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/slide-out-ajax.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:moderncart_apply_coupon`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax apply_coupon() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `admin-core/admin-menu.php:401` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin-core/admin-menu.php
+++ b/admin-core/admin-menu.php
@@ -401 +401 @@
+		// FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
 		$raw_input       = file_get_contents( 'php://input' ); // phpcs:ignore WordPressVIPMinimum.Performance.FetchingRemoteData.FileGetContentsRemoteFile
```

---

```
======================================
Round Summary

Target:          modern-cart
Version:         1.0.10
Finding:         broken_access_control via unauth-ajax:moderncart_apply_coupon
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      moderncart_apply_coupon -> apply_coupon()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
