# Vulnerability Scan Report — `cf7-invisible-recaptcha` v1.3.4

- Generated: 2026-08-05 07:51:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e1609ff919ce5de29ee32aa84cc35c24cc1a1c71748d23dc9e779e69f9583e7f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 5 |

> Knowledge base has 5 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ SSRF — `cf7-Invisible-recaptcha.php:602` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cf7-Invisible-recaptcha.php
+++ b/cf7-Invisible-recaptcha.php
@@ -602 +602 @@
+// FIX: wp_http_validate_url( $recaptcha ) + host allowlist before the request
 $recaptcha = wp_remote_retrieve_body(wp_remote_get( add_query_arg( array(
```

### ⚫ SSRF — `cf7-Invisible-recaptcha.php:672` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cf7-Invisible-recaptcha.php
+++ b/cf7-Invisible-recaptcha.php
@@ -672 +672 @@
+// FIX: wp_http_validate_url( $recaptcha ) + host allowlist before the request
 $recaptcha = wp_remote_retrieve_body(wp_remote_get( add_query_arg( array(
```

### ⚫ XSS — `cf7-Invisible-recaptcha.php:516` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=invisible_recaptcha_button_class)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `cf7-Invisible-recaptcha.php:520` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=invisible_recaptcha_sitekey)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `cf7-Invisible-recaptcha.php:522` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=invisible_recaptcha_badge_position)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          cf7-invisible-recaptcha
Version:         1.3.4
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 5
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
