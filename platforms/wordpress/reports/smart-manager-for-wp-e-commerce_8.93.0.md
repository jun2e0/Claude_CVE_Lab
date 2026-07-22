# Vulnerability Scan Report — `smart-manager-for-wp-e-commerce` v8.93.0

- Generated: 2026-07-22 08:59:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0bb51bf48333dc583870caa2e959d3f73974f3326e8333f1bebf25822c2d92eb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `class-smart-manager.php:503` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_admin_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `class-smart-manager.php:504` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sm_book_call_remind_later`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_book_call_remind_later() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `classes/deactivation-survey/class-sa-smart-manager-deactivation.php:203` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/classes/deactivation-survey/class-sa-smart-manager-deactivation.php
+++ b/classes/deactivation-survey/class-sa-smart-manager-deactivation.php
@@ -203 +203 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $api_url, $options );
```

### ⚫ XSS — `classes/class-smart-manager-admin-welcome.php:287` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-smart-manager-admin-welcome.php
+++ b/classes/class-smart-manager-admin-welcome.php
@@ -287 +287 @@
+			// FIX: esc_html( $_GET['landing-page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php if ( $_GET['landing-page'] == 'sm-about' ) echo 'nav-tab-active'; ?>" href="<?php echo esc_url( add_query_arg( array( 'landing-page' => 'sm-about' ), $this->sm_redirect_url ) ); ?>">
```

### ⚫ XSS — `classes/class-smart-manager-admin-welcome.php:290` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-smart-manager-admin-welcome.php
+++ b/classes/class-smart-manager-admin-welcome.php
@@ -290 +290 @@
+			// FIX: esc_html( $_GET['landing-page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php if ( $_GET['landing-page'] == 'sm-faqs' ) echo 'nav-tab-active'; ?>" href="<?php echo esc_url( add_query_arg( array( 'landing-page' => 'sm-faqs' ), $this->sm_redirect_url ) ); ?>">
```

---

```
======================================
Round Summary

Target:          smart-manager-for-wp-e-commerce
Version:         8.93.0
Finding:         broken_access_control via authed-ajax:dismiss_admin_notice
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      wp_ajax_dismiss_admin_notice -> dismiss_admin_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
