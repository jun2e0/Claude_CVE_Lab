# Vulnerability Scan Report — `cookies-and-content-security-policy` v2.40

- Generated: 2026-08-02 07:54:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ec52f836c27324292e5e306c465a00425ad0072b437cf19037d64e2cceab0e26`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 99 |

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/set-cacsp.php:170` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/set-cacsp.php
+++ b/inc/set-cacsp.php
@@ -170 +170 @@
+// FIX: esc_html( $cacsp_option_debug_text )   /* or esc_attr / wp_kses_post depending on context */
 echo $cacsp_option_debug_text . "\n";
```

### 🟢 HEADER_INJECTION — `inc/set-cacsp.php:12` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $cookie_filter)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/inc/set-cacsp.php
+++ b/inc/set-cacsp.php
@@ -12 +12 @@
+// FIX: strip CR/LF and sanitize before header( $normalized_cookie_filter )
 setcookie( 'cookies_and_content_security_policy', $normalized_cookie_filter, $expires, COOKIEPATH ?: '/', COOKIE_DOMAIN, is_ssl(), false );
```

### 🔵 OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:20` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -20 +20 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_actived', sanitize_text_field( $_POST['cacsp_option_actived'] ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions.php:267` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:cacsp_insert_consent_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler cacsp_insert_consent_data() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['cacsp_insert'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions.php:266` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cacsp_insert_consent_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax cacsp_insert_consent_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:582` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -582 +582 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'cacsp_option_always_scripts', cacsp_sanitize_domains( $_POST['cacsp_option_always_scripts'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:583` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -583 +583 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'cacsp_option_always_images', cacsp_sanitize_domains( $_POST['cacsp_option_always_images'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:584` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -584 +584 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'cacsp_option_always_frames', cacsp_sanitize_domains( $_POST['cacsp_option_always_frames'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:586` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -586 +586 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'cacsp_option_always_forms', cacsp_sanitize_domains( $_POST['cacsp_option_always_forms'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:589` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -589 +589 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'cacsp_option_always_worker', cacsp_sanitize_domains( $_POST['cacsp_option_always_worker'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:592` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -592 +592 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'cacsp_option_statistics_scripts', cacsp_sanitize_domains( $_POST['cacsp_option_statistics_scripts'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:593` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -593 +593 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'cacsp_option_statistics_images', cacsp_sanitize_domains( $_POST['cacsp_option_statistics_images'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:594` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -594 +594 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'cacsp_option_statistics_frames', cacsp_sanitize_domains( $_POST['cacsp_option_statistics_frames'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:596` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -596 +596 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'cacsp_option_statistics_forms', cacsp_sanitize_domains( $_POST['cacsp_option_statistics_forms'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:599` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -599 +599 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'cacsp_option_statistics_worker', cacsp_sanitize_domains( $_POST['cacsp_option_statistics_worker'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:602` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -602 +602 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'cacsp_option_experience_scripts', cacsp_sanitize_domains( $_POST['cacsp_option_experience_scripts'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:603` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -603 +603 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'cacsp_option_experience_images', cacsp_sanitize_domains( $_POST['cacsp_option_experience_images'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:604` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -604 +604 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'cacsp_option_experience_frames', cacsp_sanitize_domains( $_POST['cacsp_option_experience_frames'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:606` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -606 +606 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'cacsp_option_experience_forms', cacsp_sanitize_domains( $_POST['cacsp_option_experience_forms'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:609` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -609 +609 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'cacsp_option_experience_worker', cacsp_sanitize_domains( $_POST['cacsp_option_experience_worker'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:612` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -612 +612 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'cacsp_option_marketing_scripts', cacsp_sanitize_domains( $_POST['cacsp_option_marketing_scripts'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:613` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -613 +613 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'cacsp_option_marketing_images', cacsp_sanitize_domains( $_POST['cacsp_option_marketing_images'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:614` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -614 +614 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'cacsp_option_marketing_frames', cacsp_sanitize_domains( $_POST['cacsp_option_marketing_frames'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:616` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -616 +616 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'cacsp_option_marketing_forms', cacsp_sanitize_domains( $_POST['cacsp_option_marketing_forms'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:619` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -619 +619 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'cacsp_option_marketing_worker', cacsp_sanitize_domains( $_POST['cacsp_option_marketing_worker'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:628` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -628 +628 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_text_header', cacsp_sanitize_text_field_with_html( $_POST['cacsp_option_text_header'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:629` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -629 +629 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_text_info', cacsp_sanitize_text_field_with_html( $_POST['cacsp_option_text_info'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:630` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -630 +630 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_text_link_text', cacsp_sanitize_text_field_with_html( $_POST['cacsp_option_text_link_text'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:631` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -631 +631 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_text_settings', cacsp_sanitize_text_field_with_html( $_POST['cacsp_option_text_settings'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:632` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -632 +632 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_text_always_allow_header', cacsp_sanitize_text_field_with_html( $_POST['cacsp_option_text_always_allow_header'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:633` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -633 +633 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_text_always_allow_description', cacsp_sanitize_text_field_with_html( $_POST['cacsp_option_text_always_allow_description'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:634` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -634 +634 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_text_statistics_header', cacsp_sanitize_text_field_with_html( $_POST['cacsp_option_text_statistics_header'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:635` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -635 +635 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_text_statistics_description', cacsp_sanitize_text_field_with_html( $_POST['cacsp_option_text_statistics_description'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:636` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -636 +636 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_text_experience_header', cacsp_sanitize_text_field_with_html( $_POST['cacsp_option_text_experience_header'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:637` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -637 +637 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_text_experience_description', cacsp_sanitize_text_field_with_html( $_POST['cacsp_option_text_experience_description'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:638` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -638 +638 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_text_marketing_header', cacsp_sanitize_text_field_with_html( $_POST['cacsp_option_text_marketing_header'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:639` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -639 +639 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_text_marketing_description', cacsp_sanitize_text_field_with_html( $_POST['cacsp_option_text_marketing_description'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:640` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -640 +640 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_settings_button', cacsp_sanitize_text_field_with_html( $_POST['cacsp_option_settings_button'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:641` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -641 +641 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_refuse_button', cacsp_sanitize_text_field_with_html( $_POST['cacsp_option_refuse_button'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:642` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -642 +642 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_accept_all_button', cacsp_sanitize_text_field_with_html( $_POST['cacsp_option_accept_all_button'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:643` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -643 +643 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_save_button', cacsp_sanitize_text_field_with_html( $_POST['cacsp_option_save_button'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:644` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -644 +644 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_text_close', cacsp_sanitize_text_field_with_html( $_POST['cacsp_option_text_close'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:645` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -645 +645 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_review_settings_description', cacsp_sanitize_text_field_with_html( $_POST['cacsp_review_settings_description'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:646` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -646 +646 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_review_settings_button', cacsp_sanitize_text_field_with_html( $_POST['cacsp_review_settings_button'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:647` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -647 +647 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_not_allowed_description', cacsp_sanitize_text_field_with_html( $_POST['cacsp_not_allowed_description'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:648` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -648 +648 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_not_allowed_button', cacsp_sanitize_text_field_with_html( $_POST['cacsp_not_allowed_button'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:649` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -649 +649 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'save_cacsp_settings_texts', cacsp_sanitize_text_field_with_html( $_POST['save_cacsp_settings_texts'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:654` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -654 +654 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_only_csp', intval( isset( $_POST['cacsp_option_only_csp'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:655` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -655 +655 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_own_style', intval( isset( $_POST['cacsp_option_own_style'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:656` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -656 +656 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_own_js', intval( isset( $_POST['cacsp_option_own_js'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:657` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -657 +657 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_settings_save_consent', intval( isset( $_POST['cacsp_option_settings_save_consent'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:658` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -658 +658 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_forms', intval( isset( $_POST['cacsp_option_forms'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:659` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -659 +659 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_worker', intval( isset( $_POST['cacsp_option_worker'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:660` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -660 +660 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_blob', intval( isset( $_POST['cacsp_option_blob'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:661` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -661 +661 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_data', intval( isset( $_POST['cacsp_option_data'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:662` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -662 +662 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_disable_unsafe_inline', intval( isset( $_POST['cacsp_option_disable_unsafe_inline'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:663` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -663 +663 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_disable_unsafe_eval', intval( isset( $_POST['cacsp_option_disable_unsafe_eval'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:664` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -664 +664 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_disable_content_not_allowed_message', intval( isset( $_POST['cacsp_option_disable_content_not_allowed_message'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:665` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -665 +665 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_meta', intval( isset( $_POST['cacsp_option_meta'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:666` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -666 +666 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_debug', intval( isset( $_POST['cacsp_option_debug'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:667` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -667 +667 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_no_x_csp', intval( isset( $_POST['cacsp_option_no_x_csp'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:668` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -668 +668 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_settings_policy_link', intval( $_POST['cacsp_option_settings_policy_link'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:669` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -669 +669 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_settings_policy_link_url', cacsp_sanitize_domains( $_POST['cacsp_option_settings_policy_link_url'], false ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:670` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -670 +670 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_settings_policy_link_target', intval( isset( $_POST['cacsp_option_settings_policy_link_target'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:671` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -671 +671 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_settings_admin_email', intval( isset( $_POST['cacsp_option_settings_admin_email'] ) ));
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:672` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -672 +672 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_wpengine_compatibility_mode', intval( isset( $_POST['cacsp_option_wpengine_compatibility_mode'] ) ));
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:673` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -673 +673 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_google_consent_mode', intval( isset( $_POST['cacsp_option_google_consent_mode'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:674` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -674 +674 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_settings_expire', intval( $_POST['cacsp_option_settings_expire'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:675` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -675 +675 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_settings_timeout', intval( $_POST['cacsp_option_settings_timeout'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:676` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -676 +676 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_bypass_ip', intval( isset( $_POST['cacsp_option_bypass_ip'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:677` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -677 +677 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_bypass_ips', cacsp_sanitize_ip( $_POST['cacsp_option_bypass_ips'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:682` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -682 +682 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_banner', intval( isset( $_POST['cacsp_option_banner'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:683` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -683 +683 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_banner_float', intval( isset( $_POST['cacsp_option_banner_float'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:684` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -684 +684 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_banner_float_small', intval( isset( $_POST['cacsp_option_banner_float_small'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:685` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -685 +685 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_allow_use_site', intval( isset( $_POST['cacsp_option_allow_use_site'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:686` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -686 +686 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_grandma', intval( isset( $_POST['cacsp_option_grandma'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:687` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -687 +687 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_hide_unused_settings_row', intval( isset( $_POST['cacsp_option_hide_unused_settings_row'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:688` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -688 +688 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_show_refuse_button', intval( isset( $_POST['cacsp_option_show_refuse_button'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:689` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -689 +689 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_settings_close_button', intval( isset( $_POST['cacsp_option_settings_close_button'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:690` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -690 +690 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_dark_mode', intval( isset( $_POST['cacsp_option_dark_mode'] ) ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:702` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -702 +702 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_backdrop', sanitize_hex_color( $_POST['cacsp_option_color_backdrop'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:703` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -703 +703 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_modal_bg', sanitize_hex_color( $_POST['cacsp_option_color_modal_bg'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:704` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -704 +704 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_modal_header_bg', sanitize_hex_color( $_POST['cacsp_option_color_modal_header_bg'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:705` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -705 +705 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_modal_list_border', sanitize_hex_color( $_POST['cacsp_option_color_modal_list_border'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:706` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -706 +706 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_modal_text_color', sanitize_hex_color( $_POST['cacsp_option_color_modal_text_color'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:707` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -707 +707 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_modal_header_text_color', sanitize_hex_color( $_POST['cacsp_option_color_modal_header_text_color'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:708` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -708 +708 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_text_on', sanitize_hex_color( $_POST['cacsp_option_color_text_on'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:709` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -709 +709 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_disabled', sanitize_hex_color( $_POST['cacsp_option_color_disabled'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:710` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -710 +710 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_off', sanitize_hex_color( $_POST['cacsp_option_color_off'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:711` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -711 +711 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_on', sanitize_hex_color( $_POST['cacsp_option_color_on'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:712` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -712 +712 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_settings_button', sanitize_hex_color( $_POST['cacsp_option_color_settings_button'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:713` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -713 +713 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_settings_button_border', sanitize_hex_color( $_POST['cacsp_option_color_settings_button_border'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:714` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -714 +714 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_settings_button_text', sanitize_hex_color( $_POST['cacsp_option_color_settings_button_text'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:715` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -715 +715 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_refuse_button', sanitize_hex_color( $_POST['cacsp_option_color_refuse_button'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:716` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -716 +716 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_refuse_button_border', sanitize_hex_color( $_POST['cacsp_option_color_refuse_button_border'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:717` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -717 +717 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_refuse_button_text', sanitize_hex_color( $_POST['cacsp_option_color_refuse_button_text'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:718` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -718 +718 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_save_button', sanitize_hex_color( $_POST['cacsp_option_color_save_button'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:719` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -719 +719 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_save_button_border', sanitize_hex_color( $_POST['cacsp_option_color_save_button_border'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:720` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -720 +720 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_save_button_text', sanitize_hex_color( $_POST['cacsp_option_color_save_button_text'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:721` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -721 +721 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_accept_button', sanitize_hex_color( $_POST['cacsp_option_color_accept_button'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:722` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -722 +722 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_accept_button_border', sanitize_hex_color( $_POST['cacsp_option_color_accept_button_border'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:723` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -723 +723 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_color_accept_button_text', sanitize_hex_color( $_POST['cacsp_option_color_accept_button_text'] ) );
```

### ⚫ OPTIONS_WRITE — `inc/settings-cacsp-update-options.php:728` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-update-options.php
+++ b/inc/settings-cacsp-update-options.php
@@ -728 +728 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'cacsp_option_use', sanitize_text_field( $_POST['cacsp_option_use'] ) );
```

### ⚫ XSS — `inc/settings-cacsp-tab-consent.php:379` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/settings-cacsp-tab-consent.php
+++ b/inc/settings-cacsp-tab-consent.php
@@ -379 +379 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page" value="<?php echo isset($_REQUEST['page']) ? esc_attr(wp_unslash($_REQUEST['page'])) : 'cacsp_settings'; ?>" />
```

---

```
======================================
Round Summary

Target:          cookies-and-content-security-policy
Version:         2.40
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 99
Root Cause:      echo $cacsp_option_debug_text . "\n";
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
