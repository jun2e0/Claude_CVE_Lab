# Vulnerability Scan Report — `woo-multistep-checkout` v2.3.4

- Generated: 2026-07-29 06:13:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8fc77437849b89f690a57094d83eec9ebc74659c54e0e69c05ab0d2e872faec7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-thwmscf-settings.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hide_thwmscf_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hide_thwmscf_admin_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-thwmscf-settings.php:66` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:thwmscf_deactivation_reason`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax thwmscf_deactivation_reason() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `classes/class-thwmscf-settings.php:565` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-thwmscf-settings.php
+++ b/classes/class-thwmscf-settings.php
@@ -565 +565 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post('https://feedback.themehigh.in/api/add_feedbacks', array(
```

### ⚫ XSS — `classes/class-thwmscf-settings.php:809` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-thwmscf-settings.php
+++ b/classes/class-thwmscf-settings.php
@@ -809 +809 @@
+			// FIX: esc_html( $active )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<a class="nav-tab thwmscf-admin-tab '.esc_attr( $active ).'" href="'. esc_url(admin_url('admin.php?page=woo_multistep_checkout&tab='.$key)) .'"><span class="thwmscf-tab-icon thwmscf-icon-'.esc_attr( $key ).'"></span><label>'.esc_html( $value ).'</label></a>';
```

---

```
======================================
Round Summary

Target:          woo-multistep-checkout
Version:         2.3.4
Finding:         broken_access_control via authed-ajax:hide_thwmscf_admin_notice
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      wp_ajax_hide_thwmscf_admin_notice -> hide_thwmscf_admin_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
