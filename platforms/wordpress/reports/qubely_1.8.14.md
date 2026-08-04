# Vulnerability Scan Report — `qubely` v1.8.14

- Generated: 2026-08-04 00:52:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6590070cb78054f91a8335755b695262aea38312a6d3657b2bbb6fcf6871f54d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `core/QUBELY.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:qubely_send_form_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. unauth-ajax handler qubely_send_form_data() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['qubely_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `core/QUBELY.php:1786` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 3 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/QUBELY.php
+++ b/core/QUBELY.php
@@ -1786 +1786 @@
+            // FIX: wp_http_validate_url( $verify ) + host allowlist before the request
             $verify    = wp_remote_get("https://www.google.com/recaptcha/api/siteverify?secret={$secretKey}&response={$captcha}");
```

---

```
======================================
Round Summary

Target:          qubely
Version:         1.8.14
Finding:         broken_access_control via unauth-ajax:qubely_send_form_data
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      qubely_send_form_data -> qubely_send_form_data()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
