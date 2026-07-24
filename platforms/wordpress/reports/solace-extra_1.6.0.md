# Vulnerability Scan Report — `solace-extra` v1.6.0

- Generated: 2026-07-24 00:21:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e4ed23d5b3fc7595d91e3ac5db6a6ab18d16727e2066c28df4d336f0d751e1e9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 10 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### ⚪ LFI — `sitebuilder/sitebuilder.php:221` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/sitebuilder/sitebuilder.php
+++ b/sitebuilder/sitebuilder.php
@@ -221 +221 @@
+        // FIX: use an allowlist; validate_file($conditions) and restrict to a known base dir
         array_unshift( $conditions, array( 'type' => 'include', 'value' => 'basic-global' ) );
```

### ⚪ DESERIALIZE — `sitebuilder/sitebuilder.php:2021` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/sitebuilder/sitebuilder.php
+++ b/sitebuilder/sitebuilder.php
@@ -2021 +2021 @@
+            // FIX: json_decode($conditions) OR unserialize($conditions, ['allowed_classes' => false])
             $conditions = maybe_unserialize($conditions);
```

### 🟣 BROKEN_ACCESS_CONTROL — `solace-extra.php:347` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:solace_extra_upload_logo`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler solace_extra_upload_logo() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['ajax-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `solace-extra.php:346` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:solace_extra_upload_logo`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax solace_extra_upload_logo() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sitebuilder/sitebuilder.php:2288` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:save_conditions`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler solace_save_conditions() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['solace_conditions_nonce_action'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sitebuilder/sitebuilder.php:2290` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:save_edit_conditions`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler solace_save_edit_conditions() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['solace_conditions_nonce_action'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sitebuilder/sitebuilder.php:2771` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:get_elementor_content`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler solace_get_elementor_content_via_ajax() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sitebuilder/sitebuilder.php:1851` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:solace_update_sitebuilder_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax solace_update_sitebuilder_status() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sitebuilder/sitebuilder.php:1953` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:solace_update_sitebuilder_all_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax solace_update_sitebuilder_all_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sitebuilder/sitebuilder.php:2287` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:save_conditions`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax solace_save_conditions() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sitebuilder/sitebuilder.php:2289` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:save_edit_conditions`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax solace_save_edit_conditions() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `elementor/widgets/form/form-handler.php:53` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:elementor_form_builder_form_ajax`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler elementor_form_builder_form_ajax() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['elementor_form_builder_form'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/export-import/class-wp-import.php:406` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/export-import/class-wp-import.php
+++ b/admin/export-import/class-wp-import.php
@@ -406 +406 @@
+						// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 						echo ' ' . esc_html( $user_id->get_error_message() );
```

### ⚫ LFI — `sitebuilder/sitebuilder.php:2070` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sitebuilder/sitebuilder.php
+++ b/sitebuilder/sitebuilder.php
@@ -2070 +2070 @@
+    // FIX: use an allowlist; validate_file($include_conditions) and restrict to a known base dir
     $include_conditions = isset($_POST['solace_sitebuilder_conditions']['include']) ? array_map('sanitize_text_field', sanitize_text_field(wp_unslash($_POST['solace_sitebuilder_conditions']['include']))) : array();
```

---

```
======================================
Round Summary

Target:          solace-extra
Version:         1.6.0
Finding:         lfi via include/require
Status:          needs_review
Candidates:      12  FalsePositives(x-verified): 2
Root Cause:      array_unshift( $conditions, array( 'type' => 'include', 'value' => 'basic-global
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
