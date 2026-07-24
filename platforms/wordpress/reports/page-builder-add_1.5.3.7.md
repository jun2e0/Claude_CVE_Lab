# Vulnerability Scan Report — `page-builder-add` v1.5.3.7

- Generated: 2026-07-24 04:47:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1a12b5600547a1b44d3b5b03c9497f9d0dc855772d318b5f203cfbb7577e1f11`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 10 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🔵 XSS — `admin/classes/ajax-requests-class.php:3073` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class.php
+++ b/admin/classes/ajax-requests-class.php
@@ -3073 +3073 @@
+			// FIX: esc_html( $ulpb_entered_shortcode )   /* or esc_attr / wp_kses_post depending on context */
 			echo do_shortcode( $ulpb_entered_shortcode );
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ulpb_subscribeForm_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ulpb_subscribeForm_ajax() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['POPB_send_Subsform_data'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ulpb_formBuilderEmail_ajax`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ulpb_formBuilderEmail_ajax() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['POPB_send_form_data'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ulpb_subscribeForm_mailchimp_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ulpb_subscribeForm_mailchimp_ajax() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['POPB_send_Subsform_data'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ulpb_cta_click_conversion_record`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ulpb_cta_click_conversion_record() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ulpb_rc_current_usr_click`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ulpb_rc_current_usr_click() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['POPB_data_clk_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ulpb_subscribeForm_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ulpb_subscribeForm_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ulpb_formBuilderEmail_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ulpb_formBuilderEmail_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ulpb_subscribeForm_mailchimp_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ulpb_subscribeForm_mailchimp_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ulpb_cta_click_conversion_record`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ulpb_cta_click_conversion_record() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ulpb_rc_current_usr_click`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ulpb_rc_current_usr_click() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `integrations/drip/Drip.php:55` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/integrations/drip/Drip.php
+++ b/integrations/drip/Drip.php
@@ -55 +55 @@
+				// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 				$input = file_get_contents("php://input");
```

### ⚫ SSRF — `admin/classes/ajax-requests-class.php:620` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $apikey/$email/$listID/$name)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class.php
+++ b/admin/classes/ajax-requests-class.php
@@ -620 +620 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://'.$dataCenter.'.api.mailchimp.com/3.0/lists/'.$listID.'/members/', array(
```

### ⚫ SSRF — `admin/classes/ajax-requests-class.php:652` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `curl_exec`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $apikey/$email/$listID/$name)]: taint reaches curl_exec

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class.php
+++ b/admin/classes/ajax-requests-class.php
@@ -652 +652 @@
+// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 $result = curl_exec($ch);
```

### ⚫ SSRF — `admin/classes/ajax-requests-class.php:1060` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class.php
+++ b/admin/classes/ajax-requests-class.php
@@ -1060 +1060 @@
+				        // FIX: wp_http_validate_url( $output ) + host allowlist before the request
 				        $output = wp_remote_post( 'https://www.google.com/recaptcha/api/siteverify?secret='.$gresecret.'&response='.$_POST['g-recaptcha-response'] );
```

### ⚫ SSRF — `admin/classes/ajax-requests-class.php:1078` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `curl_exec`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class.php
+++ b/admin/classes/ajax-requests-class.php
@@ -1078 +1078 @@
+						// FIX: wp_http_validate_url( $output ) + host allowlist before the request
 						$output = curl_exec($ch);
```

---

```
======================================
Round Summary

Target:          page-builder-add
Version:         1.5.3.7
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      11  FalsePositives(x-verified): 5
Root Cause:      echo do_shortcode( $ulpb_entered_shortcode );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
