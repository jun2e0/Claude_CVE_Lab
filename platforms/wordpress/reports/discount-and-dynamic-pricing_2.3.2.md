# Vulnerability Scan Report — `discount-and-dynamic-pricing` v2.3.2

- Generated: 2026-09-02 01:56:45Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dd34e7b44d007113614613d748f34a0e647795f5ff6cd97b3fab30bd3af53ea9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-thwdpf.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:thwdpf_deactivation_reason`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax thwdpf_deactivation_reason() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/class-thwdpf.php:552` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-thwdpf.php
+++ b/includes/class-thwdpf.php
@@ -552 +552 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post('https://feedback.themehigh.in/api/add_feedbacks', array(
```

### ⚫ XSS — `admin/class-thwdpf-admin-settings-rules.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-thwdpf-admin-settings-rules.php
+++ b/admin/class-thwdpf-admin-settings-rules.php
@@ -96 +96 @@
+			// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 			<tr class="row_<?php echo esc_attr($i); echo $enabled ? '' : ' thpladmin-disabled' ?>">
```

---

```
======================================
Round Summary

Target:          discount-and-dynamic-pricing
Version:         2.3.2
Finding:         broken_access_control via authed-ajax:thwdpf_deactivation_reason
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      wp_ajax_thwdpf_deactivation_reason -> thwdpf_deactivation_reason()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
