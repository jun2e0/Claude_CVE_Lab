# Vulnerability Scan Report — `styled-calendar-customized-google-calendars` v1.0.28

- Generated: 2026-12-13 10:39:37Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `86a8954245e61121cd04af6c901ca59cc49a742a1ee59ef96a5c193889e084c1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🔵 SSRF — `includes/rest-api-routes.php:84` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/rest-api-routes.php
+++ b/includes/rest-api-routes.php
@@ -84 +84 @@
+        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
         $response = wp_remote_get("{$cloudFunctionsBaseUrl}/googleCalendar-apiListStyledCalendars", [ 'headers' => [ 'Authorization' => $api_key ], 'timeout' => 20 ]);
```

### ⚪ SSRF — `includes/rest-api-routes.php:22` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/rest-api-routes.php
+++ b/includes/rest-api-routes.php
@@ -22 +22 @@
+        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
         $response = wp_remote_get("{$cloudFunctionsBaseUrl}/googleCalendar-apiListStyledCalendars", [ 'headers' => [ 'Authorization' => $api_key ], 'timeout' => 20 ]);
```

---

```
======================================
Round Summary

Target:          styled-calendar-customized-google-calendars
Version:         1.0.28
Finding:         ssrf via wp_remote
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_get("{$cloudFunctionsBaseUrl}/googleCalendar-apiListStyled
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
