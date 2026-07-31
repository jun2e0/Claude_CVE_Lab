# Vulnerability Scan Report — `brave-popup-builder` v0.8.6

- Generated: 2026-07-31 15:57:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `70af873cafe0b17fc679c8381d1aaf0ddb9f58e46a4c366ed6c8f47e38ac6283`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🟣 authz_review | 6 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 LFI — `lib/rest/rest.php:991` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/rest/rest.php
+++ b/lib/rest/rest.php
@@ -991 +991 @@
-        $postIDs = $request->get_param( 'include' ) ?  explode (",", $request->get_param( 'include' )) : ''; 
+        // FIX: use an allowlist; validate_file($postIDs) and restrict to a known base dir
+        $postIDs = $request->get_param( 'include' ) ?  explode (",", $request->get_param( 'include' )) : '';
```

### 🟠 LFI — `lib/rest/rest.php:1009` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/rest/rest.php
+++ b/lib/rest/rest.php
@@ -1009 +1009 @@
-        $postIDs = $request->get_param( 'include' ) ?  explode (",", $request->get_param( 'include' )) : ''; 
+        // FIX: use an allowlist; validate_file($postIDs) and restrict to a known base dir
+        $postIDs = $request->get_param( 'include' ) ?  explode (",", $request->get_param( 'include' )) : '';
```

### 🟡 XSS — `lib/helpers/forms.php:125` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/helpers/forms.php
+++ b/lib/helpers/forms.php
@@ -125 +125 @@
+// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 print_r(wp_json_encode(array('sent'=>false, 'id' => $key, 'type'=> 'required', 'message' => __('Required.', 'bravepop'))));
```

### 🟡 XSS — `lib/helpers/forms.php:129` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/helpers/forms.php
+++ b/lib/helpers/forms.php
@@ -129 +129 @@
+// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 print_r(wp_json_encode(array('sent'=>false, 'id' => $key, 'type'=> 'required', 'message' => __('Required.', 'bravepop'))));
```

### 🟡 XSS — `lib/helpers/forms.php:134` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/helpers/forms.php
+++ b/lib/helpers/forms.php
@@ -134 +134 @@
+// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 print_r(wp_json_encode(array('sent'=>false, 'id' => $key, 'type'=> 'required', 'message' => __('Required.', 'bravepop'), 'firstname'=> !$field->value[0] ? true : false, 'lastname'=>  !$field->value[1] ? true : false)));
```

### 🟢 XSS — `lib/frontend/Popup.php:448` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/lib/frontend/Popup.php
+++ b/lib/frontend/Popup.php
@@ -448 +448 @@
+// FIX: esc_html( $popup_schedule )   /* or esc_attr / wp_kses_post depending on context */
 schedule:<?php $popup_schedule = get_post_meta( $this->popupID, 'popup_schedule', true ); print_r($popup_schedule ? $popup_schedule : '{}');?>,
```

### 🟢 LFI — `lib/rest/helpers/woocommerce.php:32` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $categories/$count/$filterType/$postID/$postIDs/$tags/$type)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/rest/helpers/woocommerce.php
+++ b/lib/rest/helpers/woocommerce.php
@@ -32 +32 @@
+// FIX: use an allowlist; validate_file($args) and restrict to a known base dir
 $args = array( 'include' => $most_sold_IDS );
```

### 🟢 LFI — `lib/rest/helpers/woocommerce.php:44` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $categories/$count/$filterType/$postID/$postIDs/$tags/$type)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/rest/helpers/woocommerce.php
+++ b/lib/rest/helpers/woocommerce.php
@@ -44 +44 @@
+// FIX: use an allowlist; validate_file($args) and restrict to a known base dir
 $args = array( 'include' => $postIDs );
```

### 🟢 LFI — `lib/rest/helpers/woocommerce.php:49` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $categories/$count/$filterType/$postID/$postIDs/$tags/$type)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/rest/helpers/woocommerce.php
+++ b/lib/rest/helpers/woocommerce.php
@@ -49 +49 @@
+// FIX: use an allowlist; validate_file($args) and restrict to a known base dir
 $args = array( 'include' => $postID );
```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/brave-deal.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bravepop_deal_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax bravepop_deal_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/rate-brave.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bravepop_review_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax bravepop_review_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/helpers/forms.php:4` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:bravepop_form_submission`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler bravepop_form_submission() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['brave-ajax-form-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/helpers/stats.php:4` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:bravepop_ajax_popup_viewed`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler bravepop_ajax_popup_viewed() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['brave-ajax-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/helpers/stats.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:bravepop_ajax_popup_complete_goal`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. unauth-ajax handler bravepop_ajax_popup_complete_goal() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['brave-ajax-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/helpers/stats.php:3` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bravepop_ajax_popup_viewed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax bravepop_ajax_popup_viewed() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `lib/helpers/forms.php:461` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/helpers/forms.php
+++ b/lib/helpers/forms.php
@@ -461 +461 @@
+// FIX: wp_http_validate_url( $fieldsResponse ) + host allowlist before the request
 $fieldsResponse = wp_remote_post( 'https://www.google.com/recaptcha/api/siteverify', $args );
```

### ⚫ SSRF — `lib/helpers/forms.php:503` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/helpers/forms.php
+++ b/lib/helpers/forms.php
@@ -503 +503 @@
+// FIX: wp_http_validate_url( $fieldsResponse ) + host allowlist before the request
 $fieldsResponse = wp_remote_post( 'https://challenges.cloudflare.com/turnstile/v0/siteverify', $args );
```

### ⚫ SSRF — `lib/rest/helpers/integrations.php:319` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 3 engines agree input reaches wp_remote, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/rest/helpers/integrations.php
+++ b/lib/rest/helpers/integrations.php
@@ -319 +319 @@
+   // FIX: wp_http_validate_url( $response ) + host allowlist before the request
    $response = wp_remote_post( 'https://accounts.zoho.'.$zohoDomain.'/oauth/v2/token?&client_id='.$_POST['client_id'].'&client_secret='.$_POST['client_secret'].'&code='.$_POST['code'].'&grant_type=authorization_code', $args );
```

### ⚫ XSS — `lib/init.php:203` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/init.php
+++ b/lib/init.php
@@ -203 +203 @@
+                    // FIX: esc_html( $current_url )   /* or esc_attr / wp_kses_post depending on context */
                     'current_url' :"<?php print_r(esc_url_raw($current_url)); ?>",
```

### ⚫ XSS — `lib/init.php:222` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/init.php
+++ b/lib/init.php
@@ -222 +222 @@
+                    // FIX: esc_html( $_SERVER['HTTP_CF_VISITOR'] )   /* or esc_attr / wp_kses_post depending on context */
                     'isCloudFlare': <?php print_r(wp_json_encode( isset($_SERVER['HTTP_CF_VISITOR']) ? true : false ));?> ,
```

---

```
======================================
Round Summary

Target:          brave-popup-builder
Version:         0.8.6
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      15  FalsePositives(x-verified): 5
Root Cause:      $postIDs = $request->get_param( 'include' ) ?  explode (",", $request->get_param
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
