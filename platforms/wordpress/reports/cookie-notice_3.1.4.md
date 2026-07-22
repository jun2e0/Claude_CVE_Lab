# Vulnerability Scan Report — `cookie-notice` v3.1.4

- Generated: 2026-07-22 12:38:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `31435a046317339f5d82bc9f5b856e786ab4ac028e2b7f68ade4f87d52ff15d6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 RCE — `includes/welcome-api.php:2538` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/welcome-api.php
+++ b/includes/welcome-api.php
@@ -2538 +2538 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $design ) + allowlist
 				$design->{$field} = call_user_func( $sanitizer, $design_raw[ $field ] );
```

### 🟡 SSRF — `cookie-notice.php:1817` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cookie-notice.php
+++ b/cookie-notice.php
@@ -1817 +1817 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

## Cross-verified false positives

### ⚫ XSS — `includes/welcome-api.php:1332` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/welcome-api.php
+++ b/includes/welcome-api.php
@@ -1332 +1332 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $response );
```

---

```
======================================
Round Summary

Target:          cookie-notice
Version:         3.1.4
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $design->{$field} = call_user_func( $sanitizer, $design_raw[ $field ] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
