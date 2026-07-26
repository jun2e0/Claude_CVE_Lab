# Vulnerability Scan Report — `slim-seo` v4.9.10

- Generated: 2026-07-26 11:11:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `53ae5b042258e4fdc8215af250c8066572e5b12913d37737521fa9bccf9376d0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `src/Code.php:44` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Code.php
+++ b/src/Code.php
@@ -44 +44 @@
+// FIX: esc_html( $code )   /* or esc_attr / wp_kses_post depending on context */
 echo $code;
```

### 🟢 OPEN_REDIRECT — `src/Redirection/Redirection.php:110` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/Redirection/Redirection.php
+++ b/src/Redirection/Redirection.php
@@ -110 +110 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $to, home_url() ) )
 wp_redirect( $to, $status, 'Slim SEO' );
```

### 🟢 OPEN_REDIRECT — `src/Redirection/Redirection.php:142` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/src/Redirection/Redirection.php
+++ b/src/Redirection/Redirection.php
@@ -142 +142 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 header( 'Location: ' . $redirect_url, true, 301 );
```

### 🟢 HEADER_INJECTION — `src/Redirection/Redirection.php:142` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/src/Redirection/Redirection.php
+++ b/src/Redirection/Redirection.php
@@ -142 +142 @@
+// FIX: strip CR/LF and sanitize before header( $redirect_url )
 header( 'Location: ' . $redirect_url, true, 301 );
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Notification.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:slim_seo_dismiss_notification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          slim-seo
Version:         4.9.10
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      echo $code;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
