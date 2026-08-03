# Vulnerability Scan Report — `convertpro` v1.0.1

- Generated: 2026-08-03 05:01:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ff561c3f71a734c41e79a527cd289bd3934b79fb413e26017c964da33f72dca5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### ⚪ XSS — `includes/Template/index-view.php:46` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Template/index-view.php
+++ b/includes/Template/index-view.php
@@ -46 +46 @@
+                                                // FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo ($_GET['message'] === 'delete_success') ? 'success' : 'warning'; ?> is-dismissible">
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/Classes/Redirection.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/Classes/Redirection.php
+++ b/includes/Classes/Redirection.php
@@ -76 +76 @@
+                        // FIX: wp_safe_redirect( wp_validate_redirect( $_COOKIE[$cookieName], home_url() ) )
                         wp_redirect(home_url('/') . sanitize_text_field(wp_unslash($_COOKIE[$cookieName])));
```

### ⚫ XSS — `includes/Template/report-view.php:203` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Template/report-view.php
+++ b/includes/Template/report-view.php
@@ -203 +203 @@
+                    // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                     id: <?php echo esc_attr(sanitize_text_field(wp_unslash($_GET['id']))) ?>
```

### ⚫ XSS — `includes/Template/report-view.php:222` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Template/report-view.php
+++ b/includes/Template/report-view.php
@@ -222 +222 @@
+                    // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                     id: <?php echo esc_attr(sanitize_text_field(wp_unslash($_GET['id']))) ?>
```

---

```
======================================
Round Summary

Target:          convertpro
Version:         1.0.1
Finding:         xss via echo
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      echo ($_GET['message'] === 'delete_success') ? 'success' : 'warning'; ?> is-dism
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
