# Vulnerability Scan Report — `wpzoom-forms` v2.0.3

- Generated: 2026-07-26 07:29:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `37af50f4c36780ebc4eb6a9071d94f286c7f1d4e4f516dd45008445b33f9305a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `wpzoom-forms.php:1308` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wpzoom-forms.php
+++ b/wpzoom-forms.php
@@ -1308 +1308 @@
+								// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<option '. selected( $result->form_id, $form_id_filter_selected, true ) .' value="' . $result->form_id . '">' . $result->post_title . '</option>';
```

### 🟡 LFI — `wpzoom-forms.php:2876` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wpzoom-forms.php
+++ b/wpzoom-forms.php
@@ -2876 +2876 @@
+// FIX: use an allowlist; validate_file($response) and restrict to a known base dir
 $response = file_get_contents(
```

### 🟡 LFI — `wpzoom-forms.php:2924` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wpzoom-forms.php
+++ b/wpzoom-forms.php
@@ -2924 +2924 @@
+// FIX: use an allowlist; validate_file($result) and restrict to a known base dir
 $result = file_get_contents($url_path, false, $stream);
```

### 🟣 BROKEN_ACCESS_CONTROL — `wpzoom-forms.php:187` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-admin-post:wpzf_submit`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-admin-post handler action_form_post() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpzf_submit'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-wpzoom-forms-submission-handler.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-admin-post:wpzf_submit`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-admin-post handler handle() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpzf_submit'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `classes/class-wpzoom-forms-submission-handler.php:258` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-wpzoom-forms-submission-handler.php
+++ b/classes/class-wpzoom-forms-submission-handler.php
@@ -258 +258 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://www.google.com/recaptcha/api/siteverify', array(
```

### ⚫ SSRF — `classes/class-wpzoom-forms-submission-handler.php:276` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-wpzoom-forms-submission-handler.php
+++ b/classes/class-wpzoom-forms-submission-handler.php
@@ -276 +276 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://challenges.cloudflare.com/turnstile/v0/siteverify', array(
```

---

```
======================================
Round Summary

Target:          wpzoom-forms
Version:         2.0.3
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 2
Root Cause:      echo '<option '. selected( $result->form_id, $form_id_filter_selected, true ) .'
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
