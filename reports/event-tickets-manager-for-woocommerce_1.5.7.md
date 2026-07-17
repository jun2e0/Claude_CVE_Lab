# Vulnerability Scan Report — `event-tickets-manager-for-woocommerce` v1.5.7

- Generated: 2026-07-17 05:09:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `38292d1192f1f81d36802cc2ccf75395232cbc2665ad7ec1640934ab929f6297`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `admin/class-event-tickets-manager-for-woocommerce-admin.php:2049` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-event-tickets-manager-for-woocommerce-admin.php
+++ b/admin/class-event-tickets-manager-for-woocommerce-admin.php
@@ -2049 +2049 @@
+// FIX: wp_http_validate_url( $get_response ) + host allowlist before the request
 $get_response = wp_remote_get( $url, $args );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-event-tickets-manager-for-woocommerce-onboarding-steps.php:130` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:etmfw_skip_onboarding_popup`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler wps_etmfw_skip_onboarding_popup() writes option/meta/user/post with NO authorization guard (no current_user_can/nonce/post_password_required). Possible broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-event-tickets-manager-for-woocommerce-onboarding-steps.php:129` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:etmfw_skip_onboarding_popup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wps_etmfw_skip_onboarding_popup() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          event-tickets-manager-for-woocommerce
Version:         1.5.7
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $get_response = wp_remote_get( $url, $args );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
