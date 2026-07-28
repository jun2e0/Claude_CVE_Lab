# Vulnerability Scan Report — `email-address-encoder` v1.0.25

- Generated: 2026-07-28 00:54:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b6cc176b3ed84a846cc6066c8271c13e6d7f81184f852e594824e6672ec9c68b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eae_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax eae_dismiss_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/admin.php:354` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin.php
+++ b/includes/admin.php
@@ -354 +354 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://encoder.till.im/api/subscribe', array(
```

---

```
======================================
Round Summary

Target:          email-address-encoder
Version:         1.0.25
Finding:         broken_access_control via authed-ajax:eae_dismiss_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_eae_dismiss_notice -> eae_dismiss_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
