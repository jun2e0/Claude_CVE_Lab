# Vulnerability Scan Report — `eventadmin-volunteer-management` v1.7.1

- Generated: 2026-07-29 23:15:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fec862c5227bfd03da1255af3858159071729f0f2f54faca7765d97136cd1b51`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/registration.php:158` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/registration.php
+++ b/includes/registration.php
@@ -158 +158 @@
+// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 $result = wp_remote_post($verify_url, [
```

### ⚪ HEADER_INJECTION — `includes/registration.php:204` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/registration.php
+++ b/includes/registration.php
@@ -204 +204 @@
+    // FIX: strip CR/LF and sanitize before header( $token )
     setcookie('eventadmin_register_token', $token, time() + 3600, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), true);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/shiftselector.php:421` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eventadmin_unassign_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax eventadmin_unassign_ajax() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/registration.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/registration.php
+++ b/includes/registration.php
@@ -137 +137 @@
+// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 $result = wp_remote_post('https://www.google.com/recaptcha/api/siteverify', [
```

---

```
======================================
Round Summary

Target:          eventadmin-volunteer-management
Version:         1.7.1
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      $result = wp_remote_post($verify_url, [
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
