# Vulnerability Scan Report — `user-registration-and-login` v1.0.3

- Generated: 2026-07-30 01:37:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `484e83539442359de02ea6eba4f62ac71e00dada3ea8934da80fbe7ec89cc902`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `dew-registration-login.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ajaxlogin`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_login() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['ajax-login-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `dew-registration-login.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ajaxregister`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_register() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['ajax-register-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `dew-registration-login.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ajaxprofile`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_profile() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/dew-settings.php:129` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/dew-settings.php
+++ b/includes/dew-settings.php
@@ -129 +129 @@
+		// FIX: esc_html( $tabs[ $current ] )   /* or esc_attr / wp_kses_post depending on context */
 		<h2><?php echo esc_html( $tabs[ $current ] ); ?></h2>
```

---

```
======================================
Round Summary

Target:          user-registration-and-login
Version:         1.0.3
Finding:         broken_access_control via unauth-ajax:ajaxlogin
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      ajaxlogin -> ajax_login()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
