# Vulnerability Scan Report — `smartpay` v3.3.1

- Generated: 2026-09-18 07:47:47Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c08dbb3d2a34c920f54c5bb5b8cd8053a390feb0712365cf5501d85a0f85ab49`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 7 |
| 🟣 authz_review | 3 |
| 🧭 sweep_review | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XXE — `app/Http/Controllers/Rest/Admin/ProductController.php:225` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches DOMDocument_load with no sanitizer/guard on the path. Dataflow: XXE candidate via dataflow [multi-hop]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/app/Http/Controllers/Rest/Admin/ProductController.php
+++ b/app/Http/Controllers/Rest/Admin/ProductController.php
@@ -225 +225 @@
+            // FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
             $product->load('variations');
```

### 🟡 XSS — `resources/views/shortcodes/shared/payment_modal.php:101` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/resources/views/shortcodes/shared/payment_modal.php
+++ b/resources/views/shortcodes/shared/payment_modal.php
@@ -101 +101 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters(
```

### 🔵 FILE_UPLOAD — `app/Modules/User/UserProfile.php:164` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/Modules/User/UserProfile.php
+++ b/app/Modules/User/UserProfile.php
@@ -164 +164 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$uploaded_file = wp_handle_upload( $file, $upload_overrides );
```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Modules/User/UserProfile.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smartpay_upload_avatar`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax handle_avatar_upload() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Modules/User/UserProfile.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smartpay_remove_avatar`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax handle_avatar_remove() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Modules/User/UserRegistration.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:smartpay_user_registration`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler handle_user_registration() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['smartpay_frontend_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Modules/User/UserProfile.php:193` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from FILES reaches a maybe_unserialize store (key=smartpay_avatar_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Modules/User/UserRegistration.php:103` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `app/Modules/User/UserRegistration.php:39` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler handle_user_registration is [PUBLIC | CRITICAL+SENSITIVE] with guard=smartpay_frontend_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `app/Modules/User/UserProfile.php:260` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler handle_personal_info_update is [NO-GUARD | HIGH] with guard=wp_ajax_smartpay_update_personal_info and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `app/Modules/User/UserProfile.php:106` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler handle_avatar_upload is [PUBLIC | HIGH] with guard=smartpay_frontend_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `app/Modules/User/UserProfile.php:234` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler handle_avatar_remove is [PUBLIC | HIGH] with guard=smartpay_frontend_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `app/Modules/User/UserProfile.php:329` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler handle_password_update is [NO-GUARD | READ-ONLY+SENSITIVE] with guard=wp_ajax_smartpay_update_password and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_smartpay_user_registration -> handle_user_registration`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point wp_ajax_nopriv_smartpay_user_registration reaches handle_user_registration() with NO authorization guard, and that path touches authenticate_user() -> password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `app/Modules/Gateway/Gateways/PaypalStandard.php:221` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Modules/Gateway/Gateways/PaypalStandard.php
+++ b/app/Modules/Gateway/Gateways/PaypalStandard.php
@@ -221 +221 @@
+                // FIX: use an allowlist; validate_file($post_data) and restrict to a known base dir
                 $post_data = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          smartpay
Version:         3.3.1
Finding:         xxe via DOMDocument_load
Status:          likely_true_positive
Candidates:      14  FalsePositives(x-verified): 1
Root Cause:      $product->load('variations');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
