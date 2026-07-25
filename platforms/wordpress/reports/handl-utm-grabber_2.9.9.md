# Vulnerability Scan Report — `handl-utm-grabber` v2.9.9

- Generated: 2026-07-25 13:58:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8f99177a2bc123040c292c61ba08ef4971fed3a1b72505c1796a23641b3595ac`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `handl-utm-grabber.php:557` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:handl_notice_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax handl_notice_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ HEADER_INJECTION — `handl-utm-grabber.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/handl-utm-grabber.php
+++ b/handl-utm-grabber.php
@@ -79 +79 @@
+			// FIX: strip CR/LF and sanitize before header( $field )
 			setcookie($field, $cookie_field, time()+60*60*24*30, '/; samesite='.$samesite, $domain, $secure, $httponly);
```

### ⚫ HEADER_INJECTION — `handl-utm-grabber.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/handl-utm-grabber.php
+++ b/handl-utm-grabber.php
@@ -82 +82 @@
+			// FIX: strip CR/LF and sanitize before header( $field )
 			setcookie($field, $cookie_field, [
```

### ⚫ SSRF — `includes/onboarding/class-onboarding-manager.php:439` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/onboarding/class-onboarding-manager.php
+++ b/includes/onboarding/class-onboarding-manager.php
@@ -439 +439 @@
+// FIX: wp_http_validate_url( $res ) + host allowlist before the request
 $res = wp_remote_post( self::SIGNUP_ENDPOINT, array(
```

### ⚫ SSRF — `includes/onboarding/class-onboarding-manager.php:459` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/onboarding/class-onboarding-manager.php
+++ b/includes/onboarding/class-onboarding-manager.php
@@ -459 +459 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post( self::METADATA_ENDPOINT, array(
```

### ⚫ XSS — `lite/elementor.php:102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/elementor.php
+++ b/lite/elementor.php
@@ -102 +102 @@
+			// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 			echo esc_html( $value );
```

---

```
======================================
Round Summary

Target:          handl-utm-grabber
Version:         2.9.9
Finding:         broken_access_control via authed-ajax:handl_notice_dismiss
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 5
Root Cause:      wp_ajax_handl_notice_dismiss -> handl_notice_dismiss()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
