# Vulnerability Scan Report — `points-and-rewards-for-woocommerce` v2.10.2

- Generated: 2026-07-27 11:28:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ced955f1e395cc81000c823cec30fc69758498e7586ba8cc091cbba0fe84a299`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟡 LFI — `admin/partials/points-rewards-for-woocommerce-admin-display.php:284` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/partials/points-rewards-for-woocommerce-admin-display.php
+++ b/admin/partials/points-rewards-for-woocommerce-admin-display.php
@@ -284 +284 @@
+// FIX: use an allowlist; validate_file($wps_wpr_active_tab_file) and restrict to a known base dir
 include_once $wps_wpr_active_tab_file;
```

### 🟡 SSRF — `includes/class-points-rewards-for-woocommerce-talk-to-expert-form.php:286` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-points-rewards-for-woocommerce-talk-to-expert-form.php
+++ b/includes/class-points-rewards-for-woocommerce-talk-to-expert-form.php
@@ -286 +286 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( self::wps_wpr_get_hubspot_endpoint(), self::wps_wpr_get_hubspot_request_args( $sanitized_data ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpswings-onboarding-helper.php:121` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:skip_onboarding_popup`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler wps_wpr_skip_onboarding_popup() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpswings-onboarding-helper.php:120` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:skip_onboarding_popup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wps_wpr_skip_onboarding_popup() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          points-and-rewards-for-woocommerce
Version:         2.10.2
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      include_once $wps_wpr_active_tab_file;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
