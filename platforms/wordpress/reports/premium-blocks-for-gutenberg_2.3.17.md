# Vulnerability Scan Report — `premium-blocks-for-gutenberg` v2.3.17

- Generated: 2026-08-17 22:24:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `92fb7e94de2b618c3c54fce0a41726dda986f6fbe76d04d95af908515dc2fa09`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `admin/includes/pb-panel/class-pb-panel.php:120` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/pb-panel/class-pb-panel.php
+++ b/admin/includes/pb-panel/class-pb-panel.php
@@ -120 +120 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(
```

### 🟡 SSRF — `classes/class-pbg-blocks-helper.php:910` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-pbg-blocks-helper.php
+++ b/classes/class-pbg-blocks-helper.php
@@ -910 +910 @@
+// FIX: wp_http_validate_url( $recaptcha_response ) + host allowlist before the request
 $recaptcha_response = wp_remote_get(
```

### 🟡 SSRF — `classes/class-pbg-blocks-helper.php:933` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-pbg-blocks-helper.php
+++ b/classes/class-pbg-blocks-helper.php
@@ -933 +933 @@
+// FIX: wp_http_validate_url( $recaptcha_response ) + host allowlist before the request
 $recaptcha_response = wp_remote_get(
```

### 🟡 SSRF — `classes/class-pbg-blocks-integrations.php:410` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-pbg-blocks-integrations.php
+++ b/classes/class-pbg-blocks-integrations.php
@@ -410 +410 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(
```

### 🟡 SSRF — `classes/class-pbg-blocks-integrations.php:461` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-pbg-blocks-integrations.php
+++ b/classes/class-pbg-blocks-integrations.php
@@ -461 +461 @@
+// FIX: wp_http_validate_url( $profile_response ) + host allowlist before the request
 $profile_response = wp_remote_get(
```

### 🟢 OPTIONS_WRITE — `includes/premium-gutenberg-templates.php:144` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/premium-gutenberg-templates.php
+++ b/includes/premium-gutenberg-templates.php
@@ -144 +144 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'pbg_favorite_templates', array_values( $cleaned_favorites ) );
```

### 🟢 SSRF — `includes/premium-gutenberg-templates.php:407` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/premium-gutenberg-templates.php
+++ b/includes/premium-gutenberg-templates.php
@@ -407 +407 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($external_url, array('timeout' => 60, 'sslverify' => false));
```

### 🟢 OPTIONS_WRITE — `includes/premium-gutenberg-templates.php:469` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/premium-gutenberg-templates.php
+++ b/includes/premium-gutenberg-templates.php
@@ -469 +469 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $update_status = update_option( 'pbg_favorite_templates', $favorites );
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-pbg-blocks-helper.php:237` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:pbg_filter_posts`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_filter_posts() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['pbg_filter_posts'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-pbg-blocks-helper.php:241` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:pbg_paginate_posts`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_paginate_posts() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['pbg_paginate_posts'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          premium-blocks-for-gutenberg
Version:         2.3.17
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      10  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_get(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
