# Vulnerability Scan Report — `responsive-addons-for-elementor` v2.2.2

- Generated: 2026-07-26 02:51:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `838e88a9e024c94eb7f4bd8c0bda83971895f98685b3ee26249d2c76d601f906`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 LFI — `admin/classes/class-responsive-addons-for-elementor-theme-builder-admin.php:594` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-responsive-addons-for-elementor-theme-builder-admin.php
+++ b/admin/classes/class-responsive-addons-for-elementor-theme-builder-admin.php
@@ -594 +594 @@
+			// FIX: use an allowlist; validate_file($target_locations) and restrict to a known base dir
 			$target_locations = RAEL_Conditions::get_format_rule_value( $_POST, 'rael-hf-include-locations' );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-responsive-addons-for-elementor.php:149` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rael_mark_template_imported`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler rael_mark_template_imported() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['rael_import_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-responsive-addons-for-elementor.php:148` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rael_mark_template_imported`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rael_mark_template_imported() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `helper/class-helper.php:933` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/helper/class-helper.php
+++ b/helper/class-helper.php
@@ -933 +933 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $html );
```

### ⚫ SSRF — `includes/modules-manager/login-register/class-login-register.php:527` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/modules-manager/login-register/class-login-register.php
+++ b/includes/modules-manager/login-register/class-login-register.php
@@ -527 +527 @@
+// FIX: wp_http_validate_url( $res ) + host allowlist before the request
 $res = json_decode( wp_remote_retrieve_body( wp_remote_post( $endpoint, array( 'body' => $data ) ) ), 1 );
```

---

```
======================================
Round Summary

Target:          responsive-addons-for-elementor
Version:         2.2.2
Finding:         lfi via include/require
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 2
Root Cause:      $target_locations = RAEL_Conditions::get_format_rule_value( $_POST, 'rael-hf-inc
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
