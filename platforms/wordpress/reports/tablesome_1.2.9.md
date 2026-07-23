# Vulnerability Scan Report — `tablesome` v1.2.9

- Generated: 2026-07-23 12:14:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c31abd01765dcdc72c30325fbfb0ec5ff73078353828a022105444002fbeb6e8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟠 OPEN_REDIRECT — `includes/modules/tablesomedb-rest-api/workflow-rest-api.php:417` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/modules/tablesomedb-rest-api/workflow-rest-api.php
+++ b/includes/modules/tablesomedb-rest-api/workflow-rest-api.php
@@ -417 +417 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $api_credentials_handler, home_url() ) )
             wp_redirect($api_credentials_handler->get_redirect_url($integration));
```

### 🟢 SSRF — `includes/functions.php:663` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $integration)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -663 +663 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($connector_domain . "/wp-json/tablesome-connector/v1/oauth/exchange-token?integration=$integration", array(
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/oauth-health-monitor.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tablesome_dismiss_oauth_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          tablesome
Version:         1.2.9
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      wp_redirect($api_credentials_handler->get_redirect_url($integration));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
