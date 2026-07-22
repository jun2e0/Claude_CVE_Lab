# Vulnerability Scan Report — `estatik` v4.3.2

- Generated: 2026-07-22 08:53:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2a3d9c406770678eef82a04c07aad547b34eff072a950209cc8ec8eba37a30d8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/hooks.php:266` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $attributes)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/hooks.php
+++ b/includes/hooks.php
@@ -266 +266 @@
+// FIX: esc_html( $field_html )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'es_search_render_field_html', $field_html, $field, $attributes, $force_type );
```

### 🟢 LFI — `includes/helper-functions.php:1841` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $data/$email_type)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/helper-functions.php
+++ b/includes/helper-functions.php
@@ -1841 +1841 @@
+// FIX: use an allowlist; validate_file($emails_files[ $email_type ]) and restrict to a known base dir
 require_once $emails_files[ $email_type ];
```

### 🟢 RCE — `includes/hooks.php:39` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $attributes)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/hooks.php
+++ b/includes/hooks.php
@@ -39 +39 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $values ) + allowlist
 $values = call_user_func_array( $search_settings['values_callback']['callback'], $search_settings['values_callback']['args'] );
```

### 🔵 SQLI — `includes/classes/pages/admin/class-migration-page.php:100` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wpdb->get_col, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/pages/admin/class-migration-page.php
+++ b/includes/classes/pages/admin/class-migration-page.php
@@ -100 +100 @@
+						// FIX: $wpdb->prepare( "... WHERE col = %s", $response['post_ids'] )   /* never interpolate raw */
 						$response['post_ids'] = $wpdb->get_col( "SELECT ID FROM {$wpdb->posts} WHERE post_type='properties'" );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ajax.php:137` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:es_get_property_item`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler es_ajax_get_property_item() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ajax.php:187` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:es_search_address_components`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler es_ajax_search_address_components() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ajax.php:230` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:es_save_search`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax es_ajax_save_search() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/framework/ajax.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:es_framework_upload_file`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax es_framework_ajax_upload_file() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `includes/classes/helpers/class-cookies-container.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/helpers/class-cookies-container.php
+++ b/includes/classes/helpers/class-cookies-container.php
@@ -81 +81 @@
+			// FIX: json_decode($result) OR unserialize($result, ['allowed_classes' => false])
 			$result = unserialize( $_COOKIE[ $this->get_key_name() ], array( 'allowed_classes' => false ) );
```

### ⚫ DESERIALIZE — `includes/classes/wishlist/class-wishlist-cookie.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/wishlist/class-wishlist-cookie.php
+++ b/includes/classes/wishlist/class-wishlist-cookie.php
@@ -47 +47 @@
+			// FIX: json_decode($wishlist) OR unserialize($wishlist, ['allowed_classes' => false])
 			$wishlist = unserialize( $_COOKIE[ $this->get_key_name() ], array( 'allowed_classes' => false ) );
```

### ⚫ DESERIALIZE — `includes/classes/wishlist/class-wishlist-cookie.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/wishlist/class-wishlist-cookie.php
+++ b/includes/classes/wishlist/class-wishlist-cookie.php
@@ -63 +63 @@
+			// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 			$data = unserialize( wp_unslash( $_COOKIE[ $this->get_key_name() ] ), array( 'allowed_classes' => false ) );
```

---

```
======================================
Round Summary

Target:          estatik
Version:         4.3.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 3
Root Cause:      echo apply_filters( 'es_search_render_field_html', $field_html, $field, $attribu
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
