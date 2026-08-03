# Vulnerability Scan Report — `cookie-notice-and-consent-banner` v1.8.0

- Generated: 2026-08-03 07:42:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9cd8657949447515ec0ff51d2dd18cef582e8480ecefdf7c32918db050ccf41a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 SSRF — `includes/admin/class-cncb-admin.php:382` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-cncb-admin.php
+++ b/includes/admin/class-cncb-admin.php
@@ -382 +382 @@
+            // FIX: wp_http_validate_url( $this ) + host allowlist before the request
             wp_remote_get( $this->google_endpoint .'?feature=' . $feature . '&site=' . site_url() . '&email=' . $admin_email);
```

### 🔵 SSRF — `includes/admin/class-cncb-deactivate-popup.php:201` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-cncb-deactivate-popup.php
+++ b/includes/admin/class-cncb-deactivate-popup.php
@@ -201 +201 @@
+		    // FIX: wp_http_validate_url( $this ) + host allowlist before the request
 		    wp_remote_get( $this->google_endpoint .'?' . $reason_key . '=' . $reason_text . '&site=' . site_url() . '&email=' . $admin_email);
```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/class-cncb-deactivate-popup.php:150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-cncb-deactivate-popup.php
+++ b/includes/admin/class-cncb-deactivate-popup.php
@@ -150 +150 @@
+                                // FIX: esc_html( $reason_key )   /* or esc_attr / wp_kses_post depending on context */
                                 <label for="cncb-deactivate-feedback-<?php echo esc_attr( $reason_key ); ?>" class="cncb-deactivate-feedback-dialog-label">
```

### ⚫ XSS — `includes/admin/class-cncb-deactivate-popup.php:151` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-cncb-deactivate-popup.php
+++ b/includes/admin/class-cncb-deactivate-popup.php
@@ -151 +151 @@
+                                    // FIX: esc_html( $reason_key )   /* or esc_attr / wp_kses_post depending on context */
                                     <input id="cncb-deactivate-feedback-<?php echo esc_attr( $reason_key ); ?>" class="cncb-deactivate-feedback-dialog-input" type="radio" name="reason_key" value="<?php echo esc_attr( $reason_key ); ?>" />
```

### ⚫ XSS — `includes/admin/class-cncb-deactivate-popup.php:154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-cncb-deactivate-popup.php
+++ b/includes/admin/class-cncb-deactivate-popup.php
@@ -154 +154 @@
+                                        // FIX: esc_html( $reason_key )   /* or esc_attr / wp_kses_post depending on context */
                                         <textarea class="cncb-feedback-text" type="text" name="reason_<?php echo esc_attr( $reason_key ); ?>" placeholder="<?php echo esc_attr( $reason['input_placeholder'] ); ?>"></textarea>
```

---

```
======================================
Round Summary

Target:          cookie-notice-and-consent-banner
Version:         1.8.0
Finding:         ssrf via wp_remote
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      wp_remote_get( $this->google_endpoint .'?feature=' . $feature . '&site=' . site_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
