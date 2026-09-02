# Vulnerability Scan Report — `loginfy` v1.0.5

- Generated: 2026-09-02 22:33:58Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b5f2954b1722a494d516987f0d6ea43437a6a0d93c51ce2d9079eca5559fbb1b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| ⚫ likely_false_positive | 6 |

> Knowledge base has 6 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔶 RCE — `Inc/Classes/Pro_Upgrade.php:390` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from STORED(2nd-order) in get_sheet_promo_remote_data - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `Libs/Admin/classes/admin-options.class.php:164` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `runtime-decided call`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_save is [NO-GUARD | CRITICAL] with guard=wp_ajax_loginfy_ and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ HEADER_INJECTION — `Inc/Core/Inc/loginfy-login-template.php:844` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/Inc/Core/Inc/loginfy-login-template.php
+++ b/Inc/Core/Inc/loginfy-login-template.php
@@ -844 +844 @@
+				// FIX: strip CR/LF and sanitize before header( $hasher )
 				setcookie('wp-postpass_' . COOKIEHASH, $hasher->HashPassword(wp_unslash($_POST['post_password'])), $expire, COOKIEPATH, COOKIE_DOMAIN, $secure);
```

### ⚫ HEADER_INJECTION — `Inc/Core/Inc/templates/login-both-half.php:804` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/Inc/Core/Inc/templates/login-both-half.php
+++ b/Inc/Core/Inc/templates/login-both-half.php
@@ -804 +804 @@
+						// FIX: strip CR/LF and sanitize before header( $hasher )
 						setcookie( 'wp-postpass_' . COOKIEHASH, $hasher->HashPassword( wp_unslash( $_POST['post_password'] ) ), $expire, COOKIEPATH, COOKIE_DOMAIN, $secure );
```

### ⚫ XSS — `Inc/Core/Inc/loginfy-login-template.php:363` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Inc/Core/Inc/loginfy-login-template.php
+++ b/Inc/Core/Inc/loginfy-login-template.php
@@ -363 +363 @@
+								// FIX: esc_html( $_GET['redirect_to'] )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="hidden" name="redirect_to" value="<?php echo esc_url_raw($_GET['redirect_to']); ?>" />
```

### ⚫ XSS — `Inc/Core/Inc/loginfy-login-template.php:367` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Inc/Core/Inc/loginfy-login-template.php
+++ b/Inc/Core/Inc/loginfy-login-template.php
@@ -367 +367 @@
+								// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="hidden" name="action" value="<?php echo esc_attr($_GET['action']); ?>" />
```

### ⚫ BROKEN_ACCESS_CONTROL — `Libs/Admin/functions/actions.php:123` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:loginfy-import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax loginfy_import_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `Libs/Admin/functions/actions.php:150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:loginfy-reset`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax loginfy_reset_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          loginfy
Version:         1.0.5
Finding:         rce via callable injection
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 6
Root Cause:      $data = array_map(function (array $row) use ($header) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
