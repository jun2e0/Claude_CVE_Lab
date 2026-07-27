# Vulnerability Scan Report — `push-notification` v1.50

- Generated: 2026-07-27 12:10:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9c49ba7ac4190c910346ffa331772ca8e19ff075f4032b22a44a9b134191696f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/frontend/pn-frontend.php:91` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pn_register_subscribers`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax pn_register_subscribers() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `inc/admin/admin.php:2521` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/admin.php
+++ b/inc/admin/admin.php
@@ -2521 +2521 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $api_url, array( 'timeout' => 15, 'sslverify' => false, 'body' => $api_params ) );
```

### ⚫ XSS — `inc/admin/admin.php:2527` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/admin.php
+++ b/inc/admin/admin.php
@@ -2527 +2527 @@
+// FIX: esc_html( $response['response'] )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( array( 'response' => $response['response'] ) );
```

### ⚫ XSS — `inc/admin/admin.php:2532` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/admin.php
+++ b/inc/admin/admin.php
@@ -2532 +2532 @@
+// FIX: esc_html( $error_message )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( array( 'response' => $error_message ) );
```

---

```
======================================
Round Summary

Target:          push-notification
Version:         1.50
Finding:         broken_access_control via authed-ajax:pn_register_subscribers
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      wp_ajax_pn_register_subscribers -> pn_register_subscribers()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
