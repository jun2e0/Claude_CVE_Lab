# Vulnerability Scan Report — `pushengage` v4.2.8

- Generated: 2026-07-22 07:15:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f1d25c0df75f857925b300a2902ede9684883856021b37d3569a302af81593db`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `app/Includes/Api/ProxyController.php:173` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/app/Includes/Api/ProxyController.php
+++ b/app/Includes/Api/ProxyController.php
@@ -173 +173 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $upstream_url, $args );
```

### 🟢 HEADER_INJECTION — `app/Includes/Api/ProxyController.php:212` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/app/Includes/Api/ProxyController.php
+++ b/app/Includes/Api/ProxyController.php
@@ -212 +212 @@
+// FIX: strip CR/LF and sanitize before header( $rest_response )
 $rest_response->header( 'Content-Type', $content_type );
```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Includes/SubscriberSync.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pe_subscriber_sync`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax sync_subscriber_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          pushengage
Version:         4.2.8
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_request( $upstream_url, $args );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
