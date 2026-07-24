# Vulnerability Scan Report — `betterlinks` v2.4.13

- Generated: 2026-07-24 06:46:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b376c6489b3eeee7d6e0b2963e4eb8c933e615130f87f8b93cf8e5bfde412f0e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `includes/Services/CountryDetectionService.php:142` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $ip)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/Services/CountryDetectionService.php
+++ b/includes/Services/CountryDetectionService.php
@@ -142 +142 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $api_url, array(
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/Ajax.php:98` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:betterlinks__create_fbs_link`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax create_fbs_link() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/Ajax.php:99` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:betterlinks__update_fbs_link`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_fbs_link() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          betterlinks
Version:         2.4.13
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_get( $api_url, array(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
