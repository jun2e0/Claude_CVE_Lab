# Vulnerability Scan Report — `woo-refund-and-exchange-lite` v4.6.2

- Generated: 2026-07-27 09:40:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b4d2ebf133dd2b2d2ad8ece2320888db9dbc6cc7c4d06ba747f5f34b4e4bf107`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/class-woo-refund-and-exchange-lite-talk-to-expert-form.php:276` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-woo-refund-and-exchange-lite-talk-to-expert-form.php
+++ b/includes/class-woo-refund-and-exchange-lite-talk-to-expert-form.php
@@ -276 +276 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( self::wrael_get_hubspot_endpoint(), self::wrael_get_hubspot_request_args( $sanitized_data ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-woo-refund-and-exchange-lite-onboarding-steps.php:125` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wps_rma_send_onboarding_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wps_rma_send_onboarding_data() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wps_rma_onboarding_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-woo-refund-and-exchange-lite-onboarding-steps.php:129` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wrael_skip_onboarding_popup`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler wps_rma_skip_onboarding_popup() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-woo-refund-and-exchange-lite-onboarding-steps.php:124` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wps_rma_send_onboarding_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wps_rma_send_onboarding_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-woo-refund-and-exchange-lite-onboarding-steps.php:128` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wrael_skip_onboarding_popup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wps_rma_skip_onboarding_popup() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woo-refund-and-exchange-lite
Version:         4.6.2
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_post( self::wrael_get_hubspot_endpoint(), self::wrael_get_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
