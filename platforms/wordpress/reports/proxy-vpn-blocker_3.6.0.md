# Vulnerability Scan Report — `proxy-vpn-blocker` v3.6.0

- Generated: 2026-08-03 06:23:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `92cd1f6e74c667de926f8cd5588b4fca0871cf1803e3e2746a5ffd320180328f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 6 |

## Cross-verified false positives

### ⚫ SSRF — `includes/custom-form-handlers.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/custom-form-handlers.php
+++ b/includes/custom-form-handlers.php
@@ -45 +45 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response     = wp_remote_post( 'https://proxycheck.io/dashboard/whitelist/add/?key=' . $get_api_key, $args );
```

### ⚫ SSRF — `includes/custom-form-handlers.php:102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/custom-form-handlers.php
+++ b/includes/custom-form-handlers.php
@@ -102 +102 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response     = wp_remote_post( 'https://proxycheck.io/dashboard/whitelist/remove/?key=' . $get_api_key, $args );
```

### ⚫ SSRF — `includes/custom-form-handlers.php:144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/custom-form-handlers.php
+++ b/includes/custom-form-handlers.php
@@ -144 +144 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response     = wp_remote_post( 'https://proxycheck.io/dashboard/blacklist/add/?key=' . $get_api_key, $args );
```

### ⚫ SSRF — `includes/custom-form-handlers.php:184` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/custom-form-handlers.php
+++ b/includes/custom-form-handlers.php
@@ -184 +184 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response     = wp_remote_post( 'https://proxycheck.io/dashboard/blacklist/remove/?key=' . $get_api_key, $args );
```

### ⚫ OPEN_REDIRECT — `includes/post-additions.php:154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/post-additions.php
+++ b/includes/post-additions.php
@@ -154 +154 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
 wp_redirect( $redirect_to );
```

### ⚫ OPEN_REDIRECT — `includes/post-additions.php:218` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/post-additions.php
+++ b/includes/post-additions.php
@@ -218 +218 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
 wp_redirect( $redirect_to );
```

---

```
======================================
Round Summary

Target:          proxy-vpn-blocker
Version:         3.6.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 6
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
