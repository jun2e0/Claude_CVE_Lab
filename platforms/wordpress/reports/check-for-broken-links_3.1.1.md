# Vulnerability Scan Report — `check-for-broken-links` v3.1.1

- Generated: 2026-09-17 12:02:13Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `92e9c2a60dcb0975c6a449d7054043ec0810dd7e4b142ae05e9cb95fb570c7fd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/class-wpcbl-check-for-broken-links-connect.php:451` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpcbl-check-for-broken-links-connect.php
+++ b/includes/class-wpcbl-check-for-broken-links-connect.php
@@ -451 +451 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-wpcbl-check-for-broken-links-admin-ajax.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpcbl_dismiss_ttswp_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_ttswp_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-wpcbl-check-for-broken-links-admin-ajax.php:73` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpcbl_ilo_post_types`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ilo_post_types() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/admin/class-wpcbl-check-for-broken-links-admin-ajax.php:2227` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss_ttswp_banner is [ANY-LOGGED-IN? | HIGH] with guard=wpcbl_check_for_broken_links and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `templates/admin/rank-tracker.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin/rank-tracker.php
+++ b/templates/admin/rank-tracker.php
@@ -59 +59 @@
+	// FIX: esc_html( $wpcbl_rank_view )   /* or esc_attr / wp_kses_post depending on context */
 	<div id="wpcbl-rank-app" data-wpcbl-rank-view="<?php echo esc_attr( $wpcbl_rank_view ); ?>">
```

---

```
======================================
Round Summary

Target:          check-for-broken-links
Version:         3.1.1
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
