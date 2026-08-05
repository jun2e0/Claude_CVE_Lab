# Vulnerability Scan Report — `email-customizer-for-woocommerce` v2.7.0

- Generated: 2026-08-05 06:34:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5226f0b150a17587f0e46dc7e12b739af236f5676d33a9a8ceb4af06c535cbb5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-wecmf-settings.php:67` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:thwecm_deactivation_reason`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax thwecm_deactivation_reason() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `classes/class-wecmf-settings.php:1248` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-wecmf-settings.php
+++ b/classes/class-wecmf-settings.php
@@ -1248 +1248 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post('https://feedback.themehigh.in/api/add_feedbacks', array(
```

---

```
======================================
Round Summary

Target:          email-customizer-for-woocommerce
Version:         2.7.0
Finding:         broken_access_control via authed-ajax:thwecm_deactivation_reason
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_thwecm_deactivation_reason -> thwecm_deactivation_reason()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
