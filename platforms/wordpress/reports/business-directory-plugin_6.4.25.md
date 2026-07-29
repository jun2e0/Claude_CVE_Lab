# Vulnerability Scan Report — `business-directory-plugin` v6.4.25

- Generated: 2026-07-29 02:21:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f260455fc76b88a504c37d21e18a49af1b66a75c1a9496a05c0c70e4e2f7a640`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 RCE — `includes/utils.php:609` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [interprocedural (param $value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/utils.php
+++ b/includes/utils.php
@@ -609 +609 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 		$value = call_user_func( $sanitize, $value );
```

### 🟡 XSS — `includes/admin/csv-import.php:428` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/csv-import.php
+++ b/includes/admin/csv-import.php
@@ -428 +428 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wpbdp_render_page(
```

### 🔵 FILE_UPLOAD — `includes/admin/controllers/class-themes-admin.php:244` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches move_uploaded_file, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/controllers/class-themes-admin.php
+++ b/includes/admin/controllers/class-themes-admin.php
@@ -244 +244 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		if ( ! move_uploaded_file( $theme_file['tmp_name'], $dest ) ) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/controllers/class-onboarding-wizard.php:170` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpbdp_onboarding_consent_tracking`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_consent_tracking() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/gateways/class-stripe-gateway.php:224` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/gateways/class-stripe-gateway.php
+++ b/includes/gateways/class-stripe-gateway.php
@@ -224 +224 @@
+		// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 		$input = file_get_contents( 'php://input' );
```

### ⚫ XSS — `vendors/anet_php_sdk/lib/AuthorizeNetDPM.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vendors/anet_php_sdk/lib/AuthorizeNetDPM.php
+++ b/vendors/anet_php_sdk/lib/AuthorizeNetDPM.php
@@ -75 +75 @@
+                // FIX: esc_html( $_GET['transaction_id'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo "Thank you for your purchase! Transaction id: " . htmlentities($_GET['transaction_id']);
```

### ⚫ XSS — `vendors/anet_php_sdk/lib/AuthorizeNetDPM.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vendors/anet_php_sdk/lib/AuthorizeNetDPM.php
+++ b/vendors/anet_php_sdk/lib/AuthorizeNetDPM.php
@@ -79 +79 @@
+              // FIX: esc_html( $_GET['response_reason_text'] )   /* or esc_attr / wp_kses_post depending on context */
               echo "Sorry, an error occurred: " . htmlentities($_GET['response_reason_text']);
```

---

```
======================================
Round Summary

Target:          business-directory-plugin
Version:         6.4.25
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 3
Root Cause:      $value = call_user_func( $sanitize, $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
