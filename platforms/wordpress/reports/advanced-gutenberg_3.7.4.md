# Vulnerability Scan Report — `advanced-gutenberg` v3.7.4

- Generated: 2026-07-24 07:22:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `507377d388f068b42dc352476dbb327cf4726bef5c6ae8f10cc7cd0b4cc6e0ae`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟢 LFI — `incl/block-controls-main.php:640` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/incl/block-controls-main.php
+++ b/incl/block-controls-main.php
@@ -640 +640 @@
+// FIX: use an allowlist; validate_file($approach) and restrict to a known base dir
 return ($approach === 'include') ? $match : !$match;
```

### 🟣 BROKEN_ACCESS_CONTROL — `incl/advanced-gutenberg-main.php:66` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:advgb_contact_form_save`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler saveContactFormData() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['advgb_blockform_nonce_field'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `incl/advanced-gutenberg-main.php:68` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:advgb_newsletter_save`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler saveNewsletterData() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['advgb_blockform_nonce_field'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `incl/advanced-gutenberg-main.php:65` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:advgb_contact_form_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax saveContactFormData() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `incl/advanced-gutenberg-main.php:67` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:advgb_newsletter_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax saveNewsletterData() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `incl/advanced-gutenberg-main.php:1596` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/incl/advanced-gutenberg-main.php
+++ b/incl/advanced-gutenberg-main.php
@@ -1596 +1596 @@
+				// FIX: wp_http_validate_url( $verify ) + host allowlist before the request
 				$verify     = wp_remote_get( "https://www.google.com/recaptcha/api/siteverify?secret={$secret_key}&response={$captcha}" );
```

### ⚫ SSRF — `incl/advanced-gutenberg-main.php:1691` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/incl/advanced-gutenberg-main.php
+++ b/incl/advanced-gutenberg-main.php
@@ -1691 +1691 @@
+				// FIX: wp_http_validate_url( $verify ) + host allowlist before the request
 				$verify     = wp_remote_get( "https://www.google.com/recaptcha/api/siteverify?secret={$secret_key}&response={$captcha}" );
```

### ⚫ SSRF — `incl/advanced-gutenberg-main.php:1884` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/incl/advanced-gutenberg-main.php
+++ b/incl/advanced-gutenberg-main.php
@@ -1884 +1884 @@
+				// FIX: wp_http_validate_url( $verify ) + host allowlist before the request
 				$verify     = wp_remote_get( "https://www.google.com/recaptcha/api/siteverify?secret={$secret_key}&response={$captcha}" );
```

---

```
======================================
Round Summary

Target:          advanced-gutenberg
Version:         3.7.4
Finding:         lfi via include/require
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 3
Root Cause:      return ($approach === 'include') ? $match : !$match;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
