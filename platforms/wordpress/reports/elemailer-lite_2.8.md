# Vulnerability Scan Report — `elemailer-lite` v2.8

- Generated: 2026-08-19 12:07:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a19a400c4a5d198b8764dc78508bcbcdec9b39cdd6d2ab3ae37702d3c8b1b5de`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 3 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `integrations/elementor/library.php:341` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/integrations/elementor/library.php
+++ b/integrations/elementor/library.php
@@ -341 +341 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $api_url );
```

### 🟣 BROKEN_ACCESS_CONTROL — `core/global.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:elemailer_get_posts`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler elemailer_get_posts() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wp_rest'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/global.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:elemailer_get_posts`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax elemailer_get_posts() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `helpers/notice.php:47` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `helpers/notice.php:49` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `helpers/notice.php:36` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss is [NO-GUARD | HIGH] with guard=wp_ajax_elemailer-notices and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          elemailer-lite
Version:         2.8
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_get( $api_url );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
