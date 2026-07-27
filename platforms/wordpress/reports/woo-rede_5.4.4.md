# Vulnerability Scan Report — `woo-rede` v5.4.4

- Generated: 2026-07-27 00:19:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `79987d80ebe56c3e07385b1c84d68d5abe77fdb052c2c206e4245d561a4480e8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `Includes/LknIntegrationRedeForWoocommerceHelper.php:64` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $tid)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/Includes/LknIntegrationRedeForWoocommerceHelper.php
+++ b/Includes/LknIntegrationRedeForWoocommerceHelper.php
@@ -64 +64 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($apiUrl . '/' . $tid, array(
```

## Cross-verified false positives

### ⚫ SSRF — `Includes/LknIntegrationRedeForWoocommerceWcMaxipagoCredit.php:660` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Includes/LknIntegrationRedeForWoocommerceWcMaxipagoCredit.php
+++ b/Includes/LknIntegrationRedeForWoocommerceWcMaxipagoCredit.php
@@ -660 +660 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($apiUrl, $args);
```

### ⚫ SSRF — `Includes/LknIntegrationRedeForWoocommerceWcMaxipagoDebit.php:613` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Includes/LknIntegrationRedeForWoocommerceWcMaxipagoDebit.php
+++ b/Includes/LknIntegrationRedeForWoocommerceWcMaxipagoDebit.php
@@ -613 +613 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($apiUrl, $args);
```

---

```
======================================
Round Summary

Target:          woo-rede
Version:         5.4.4
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      $response = wp_remote_get($apiUrl . '/' . $tid, array(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
