# Vulnerability Scan Report — `testimonial-slider-and-showcase` v2.4.1

- Generated: 2026-08-03 03:00:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6050db7778ac2d5075f5465baf7c742124c16035b65139a1affeb95f852d2479`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `lib/classes/TSSProInit.php:364` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/lib/classes/TSSProInit.php
+++ b/lib/classes/TSSProInit.php
@@ -364 +364 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( TSSPro()->options['settings'], $data );
```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/classes/TSSFrontEndSubmission.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tss_submit_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tss_submit_action() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/classes/TSSFrontEndSubmission.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tss_submit_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax tss_submit_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/classes/TSSItemSorting.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tss-update-menu-order`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_menu_order() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/classes/TSSProLoadMoreResponse.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tssLoadMore`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tssLoadMore() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `lib/classes/TSSProHelper.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/lib/classes/TSSProHelper.php
+++ b/lib/classes/TSSProHelper.php
@@ -42 +42 @@
+				// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 				$response = isset( $_REQUEST['g-recaptcha-response'] ) ? wp_remote_get( 'https://www.google.com/recaptcha/api/siteverify?secret=' . $recaptcha_secret . '&response=' . sanitize_text_field( wp_unslash( $_REQUEST['g-recaptcha-response'] ) ) ) : null;
```

---

```
======================================
Round Summary

Target:          testimonial-slider-and-showcase
Version:         2.4.1
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      update_option( TSSPro()->options['settings'], $data );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
