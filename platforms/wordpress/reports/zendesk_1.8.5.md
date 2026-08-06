# Vulnerability Scan Report — `zendesk` v1.8.5

- Generated: 2026-08-06 04:12:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `429e7cdabad83ff91506c9e68a56eac6f3dc2e866ee64d38545b836d9ec6ab84`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### ⚪ XSS — `classes/zendesk-wordpress-ajax.php:572` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/zendesk-wordpress-ajax.php
+++ b/classes/zendesk-wordpress-ajax.php
@@ -572 +572 @@
+    // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
     die( $message );
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `zendesk-support.php:684` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/zendesk-support.php
+++ b/zendesk-support.php
@@ -684 +684 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $timestamp, home_url() ) )
         wp_redirect( wp_login_url( wp_login_url() . '?action=zendesk-remote-login&timestamp=' . urlencode( $timestamp ) . '&return_to=' . urlencode( $return_to ) ) );
```

### ⚫ XSS — `zendesk-support.php:716` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/zendesk-support.php
+++ b/zendesk-support.php
@@ -716 +716 @@
+        // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
         <p><?php _e( 'Remote authentication failed: ', 'zendesk' ); ?><?php echo esc_html($message); ?>.</p>
```

---

```
======================================
Round Summary

Target:          zendesk
Version:         1.8.5
Finding:         xss via die/exit
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      die( $message );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
