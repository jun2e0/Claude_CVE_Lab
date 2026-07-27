# Vulnerability Scan Report — `hfd-epost-integration` v2.21

- Generated: 2026-07-27 13:19:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `161a9253805880f9a91a5b0859b3db3039085d36e67424ef1dbfd5502bbad939`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `class/Admin.php:82` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class/Admin.php
+++ b/class/Admin.php
@@ -82 +82 @@
+// FIX: wp_http_validate_url( $response_run ) + host allowlist before the request
 $response_run = wp_remote_request( $cancel_shipment_url, $args );
```

### 🟣 BROKEN_ACCESS_CONTROL — `class/Admin.php:55` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hfd_epost_cancel_shipment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax epostCancelEpostShipment() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          hfd-epost-integration
Version:         2.21
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $response_run = wp_remote_request( $cancel_shipment_url, $args );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
