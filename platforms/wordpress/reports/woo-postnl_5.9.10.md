# Vulnerability Scan Report — `woo-postnl` v5.9.10

- Generated: 2026-07-26 06:33:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2be69b5d3fa5ce374d48552d9089ab6b281dbd00ac9d50002266b5a38dc99347`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `src/Frontend/Fill_In_With_Postnl_Handler.php:118` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Frontend/Fill_In_With_Postnl_Handler.php
+++ b/src/Frontend/Fill_In_With_Postnl_Handler.php
@@ -118 +118 @@
+// FIX: wp_http_validate_url( $token_response ) + host allowlist before the request
 $token_response = wp_remote_post(
```

### 🟡 SSRF — `src/Frontend/Fill_In_With_Postnl_Handler.php:155` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Frontend/Fill_In_With_Postnl_Handler.php
+++ b/src/Frontend/Fill_In_With_Postnl_Handler.php
@@ -155 +155 @@
+// FIX: wp_http_validate_url( $user_info_response ) + host allowlist before the request
 $user_info_response = wp_remote_get(
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Order/Single.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:postnl_send_smart_return_email`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler postnl_send_smart_return_email() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['postnl_send_smart_return_email'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Order/Single.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:postnl_send_smart_return_email`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax postnl_send_smart_return_email() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woo-postnl
Version:         5.9.10
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $token_response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
