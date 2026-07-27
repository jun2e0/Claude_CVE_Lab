# Vulnerability Scan Report — `userswp-social-login` v1.5.7

- Generated: 2026-07-27 06:55:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `911e23cadac641940f25db32473b0e46be0ff6e9fea3cbe31510bbda0d21cd2f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/social.php:129` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/social.php
+++ b/includes/social.php
@@ -129 +129 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo $data;
```

### 🟠 XSS — `includes/social.php:600` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $redirect_to)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/social.php
+++ b/includes/social.php
@@ -600 +600 @@
+			// FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
 			uwp_error_log('Invalid username or incorrect password. Data:'. print_r($_REQUEST));
```

### 🟡 XSS — `includes/social.php:150` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/social.php
+++ b/includes/social.php
@@ -150 +150 @@
+// FIX: esc_html( $hybridauth_user_profile )   /* or esc_attr / wp_kses_post depending on context */
 echo $hybridauth_user_profile;
```

### 🟡 XSS — `includes/social.php:174` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/social.php
+++ b/includes/social.php
@@ -174 +174 @@
+// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 echo $user_id;
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-uwp-social.php:110` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:uwp_social_dismiss_authuri_notice`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler dismiss_notice() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-uwp-social.php:111` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:uwp_social_dismiss_authuri_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          userswp-social-login
Version:         1.5.7
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      echo $data;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
