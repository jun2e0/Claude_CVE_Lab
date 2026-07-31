# Vulnerability Scan Report — `greenshift-animation-and-page-builder-blocks` v13.1.4

- Generated: 2026-07-31 06:47:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3865a2d856aa47a90f645b657a5a5a3ba3b5aa9e285d2ce0c9d48258139a1454`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `settings.php:616` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -616 +616 @@
+											// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 											update_option('gspb_css_save', sanitize_text_field($_POST['gspb_settings_option']));
```

### 🟣 BROKEN_ACCESS_CONTROL — `blockrender/element/block.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-admin-post:greenshift_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-admin-post handler process_form() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `blockrender/element/block.php:1037` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/blockrender/element/block.php
+++ b/blockrender/element/block.php
@@ -1037 +1037 @@
+// FIX: wp_http_validate_url( $verify_response ) + host allowlist before the request
 $verify_response = wp_remote_post($verify_url, array(
```

### ⚫ XSS — `includes/importer.php:252` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/importer.php
+++ b/includes/importer.php
@@ -252 +252 @@
+// FIX: esc_html( $importcontent )   /* or esc_attr / wp_kses_post depending on context */
 echo $importcontent; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚫ BROKEN_ACCESS_CONTROL — `settings.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:gspb_generate_stylebook`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax gspb_generate_stylebook() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          greenshift-animation-and-page-builder-blocks
Version:         13.1.4
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      update_option('gspb_css_save', sanitize_text_field($_POST['gspb_settings_option'
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
