# Vulnerability Scan Report — `facebook-for-woocommerce` v3.7.6

- Generated: 2026-07-31 06:48:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4136e23ad0731db4fd3fca195684e272645056aa4100b2182556aad0e67a18db`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 4 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `facebook-commerce-admin-notice.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wc_facebook_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `facebook-commerce.php:342` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ajax_display_test_result`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_display_test_result() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/Events/ReleaseSignalsAjax.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Events/ReleaseSignalsAjax.php
+++ b/includes/Events/ReleaseSignalsAjax.php
@@ -63 +63 @@
+		// FIX: use an allowlist; validate_file($raw_body) and restrict to a known base dir
 		$raw_body = file_get_contents( 'php://input' );
```

### ⚫ XSS — `facebook-commerce.php:782` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/facebook-commerce.php
+++ b/facebook-commerce.php
@@ -782 +782 @@
+				// FIX: esc_html( $_GET['url'] )   /* or esc_attr / wp_kses_post depending on context */
 				popupOrigin: '<?php echo isset( $_GET['url'] ) ? esc_js( sanitize_text_field( wp_unslash( $_GET['url'] ) ) ) : 'https://www.facebook.com/'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>',
```

---

```
======================================
Round Summary

Target:          facebook-for-woocommerce
Version:         3.7.6
Finding:         broken_access_control via authed-ajax:wc_facebook_dismiss_notice
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      wp_ajax_wc_facebook_dismiss_notice -> ajax_dismiss_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
