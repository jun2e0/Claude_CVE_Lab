# Vulnerability Scan Report — `wecantrack` v5.1.1

- Generated: 2026-07-29 06:51:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d11dfbbaff3a72e9e71ac2981c1311af95e92c32aa2b96ebee2aeb364b70aa9c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `WecantrackApp.php:573` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/WecantrackApp.php
+++ b/WecantrackApp.php
@@ -573 +573 @@
+                // FIX: strip CR/LF and sanitize before header( $_COOKIE['_wct_http_referrer_2'] )
                 setcookie('_wct_http_referrer_1', $_COOKIE['_wct_http_referrer_2'], time()+60*60*4, '/');
```

### 🟣 BROKEN_ACCESS_CONTROL — `WecantrackAdmin.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wecantrack_form_response`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax the_form_response() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `WecantrackAdmin.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wecantrack_advanced_settings_response`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax advanced_settings_response() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `WecantrackApp.php:335` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/WecantrackApp.php
+++ b/WecantrackApp.php
@@ -335 +335 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(WECANTRACK_API_BASE_URL . '/api/v1/clickout', [
```

### ⚫ SSRF — `WecantrackHelper.php:223` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $site_url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/WecantrackHelper.php
+++ b/WecantrackHelper.php
@@ -223 +223 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($api_url, [
```

### ⚫ XSS — `wecantrack.php:336` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wecantrack.php
+++ b/wecantrack.php
@@ -336 +336 @@
+            // FIX: esc_html( $_GET['afflink'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<p><a href="' . esc_url($_GET['afflink']) . '">Go to offer</a></p>';
```

---

```
======================================
Round Summary

Target:          wecantrack
Version:         5.1.1
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 3
Root Cause:      setcookie('_wct_http_referrer_1', $_COOKIE['_wct_http_referrer_2'], time()+60*60
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
