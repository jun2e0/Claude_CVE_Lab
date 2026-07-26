# Vulnerability Scan Report — `wpcom-member` v1.7.26

- Generated: 2026-07-26 08:49:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6259b2b475c9d9d64fe3ecf4dad11513fe3c4ed3bb00e3ec4c8ea06ce8ed7c6a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 7 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/includes/class-plugin-panel.php:86` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-plugin-panel.php
+++ b/admin/includes/class-plugin-panel.php
@@ -86 +86 @@
+                    // FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
                     <li<?php echo $i==$active?' class="active"':''?>>
```

### 🟠 XSS — `admin/includes/class-plugin-panel.php:94` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-plugin-panel.php
+++ b/admin/includes/class-plugin-panel.php
@@ -94 +94 @@
+                    // FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
                     <div class="wpcom-panel-item<?php echo $i==$active?' active':''?>">
```

### 🟠 XSS — `admin/includes/class-plugin-panel.php:126` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-plugin-panel.php
+++ b/admin/includes/class-plugin-panel.php
@@ -126 +126 @@
+        // FIX: esc_html( $index )   /* or esc_attr / wp_kses_post depending on context */
         <form class="form-horizontal active-form wpcom-panel-item<?php echo $index==$cur?' active':''?>" id="wpcom-active-form" method="post" action="">
```

### 🟠 HEADER_INJECTION — `includes/class-sesstion.php:143` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/class-sesstion.php
+++ b/includes/class-sesstion.php
@@ -143 +143 @@
+                // FIX: strip CR/LF and sanitize before header( $session_prefix )
                 @setcookie('_s_prefix', $session_prefix, time()+315360000, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), true);
```

### 🟡 XSS — `includes/class-member.php:887` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-member.php
+++ b/includes/class-member.php
@@ -887 +887 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->load_template('comment', [ 'comment' => $comment ]);
```

### 🟡 SSRF — `includes/form-validation.php:703` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/form-validation.php
+++ b/includes/form-validation.php
@@ -703 +703 @@
+// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 $result = wp_remote_request(
```

### 🟡 SSRF — `includes/form-validation.php:749` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/form-validation.php
+++ b/includes/form-validation.php
@@ -749 +749 @@
+// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 $result = wp_remote_request(
```

### 🔵 HEADER_INJECTION — `includes/class-member.php:1422` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches setcookie, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-member.php
+++ b/includes/class-member.php
@@ -1422 +1422 @@
+                    // FIX: strip CR/LF and sanitize before header( $rp_cookie )
                     setcookie( $rp_cookie, $value, 0, '/', COOKIE_DOMAIN, is_ssl(), true );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/form-validation.php:108` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpcom_login`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler wpcom_ajax_login() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/form-validation.php:215` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpcom_register`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler wpcom_ajax_register() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/form-validation.php:538` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpcom_accountbind`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler wpcom_accountbind() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/form-validation.php:868` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpcom_social_unbind`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler wpcom_social_unbind() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/form-validation.php:537` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpcom_accountbind`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax wpcom_accountbind() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/social-login.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpcom_sl_create`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler create() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpcom_social_login2'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/social-login.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpcom_sl_create`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax create() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/social-login.php:1162` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/social-login.php
+++ b/includes/social-login.php
@@ -1162 +1162 @@
+            // FIX: use an allowlist; validate_file($xml) and restrict to a known base dir
             $xml = file_get_contents('php://input');
```

### ⚫ XSS — `includes/class-member.php:653` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-member.php
+++ b/includes/class-member.php
@@ -653 +653 @@
+                                // FIX: esc_html( $_POST['by'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <?php if(is_wpcom_enable_phone()){ ?><option value="phone"<?php echo (isset($_POST['by']) && $_POST['by'] === 'phone' ? ' selected' : '');?>><?php echo esc_html_x( 'Phone number', 'Verify', WPMX_TD ); ?></option><?php } ?>
```

### ⚫ XSS — `includes/class-member.php:654` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-member.php
+++ b/includes/class-member.php
@@ -654 +654 @@
+                                // FIX: esc_html( $_POST['by'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <option value="email"<?php echo (isset($_POST['by']) && $_POST['by'] === 'email' ? ' selected' : '');?>><?php echo esc_html_x( 'Email address', 'Verify', WPMX_TD ); ?></option>
```

### ⚫ XSS — `includes/social-login.php:1203` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/social-login.php
+++ b/includes/social-login.php
@@ -1203 +1203 @@
+                // FIX: esc_html( $_GET['echostr'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo wp_kses_post($_GET['echostr']);
```

---

```
======================================
Round Summary

Target:          wpcom-member
Version:         1.7.26
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      15  FalsePositives(x-verified): 4
Root Cause:      <li<?php echo $i==$active?' class="active"':''?>>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
