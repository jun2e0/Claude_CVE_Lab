# Vulnerability Scan Report — `slider-hero` v9.1.7

- Generated: 2026-07-26 05:51:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `681da2b9dc0515dc97a700739b8c7df3365880aec0d53d2aff5a6fca251ba684`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `option-tree/includes/ot-functions-admin.php:3745` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $insertion)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/option-tree/includes/ot-functions-admin.php
+++ b/option-tree/includes/ot-functions-admin.php
@@ -3745 +3745 @@
+// FIX: sanitize_file_name( basename( $f ) ) + base-dir containment check
 fwrite( $f, "{$insertion}\n" ); // phpcs:ignore
```

### 🟢 PATH_TRAVERSAL — `option-tree/includes/ot-functions-admin.php:3756` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $insertion)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/option-tree/includes/ot-functions-admin.php
+++ b/option-tree/includes/ot-functions-admin.php
@@ -3756 +3756 @@
+// FIX: sanitize_file_name( basename( $f ) ) + base-dir containment check
 fwrite( $f, "{$insertion}\n" ); // phpcs:ignore
```

### 🟢 DESERIALIZE — `option-tree/includes/ot-functions-admin.php:5074` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $value)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/option-tree/includes/ot-functions-admin.php
+++ b/option-tree/includes/ot-functions-admin.php
@@ -5074 +5074 @@
+// FIX: json_decode($decoded) OR unserialize($decoded, ['allowed_classes' => false])
 $decoded = maybe_unserialize( $decoded );
```

### 🟣 BROKEN_ACCESS_CONTROL — `class-plugin-deactivate-feedback.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:goodbye_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax goodbye_form_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `qcld-slider-main.php:116` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:qcld_sliderhero_actions`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler qcld_sliderhero_free_ajax_action_callback() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['qchero_on_image_', 'qchero_remove_image_', 'qchero_save_all_', 'qchero_save_image_', 'qchero_save_images_'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `qcld-slider-main.php:114` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:qcld_sliderhero_actions`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax qcld_sliderhero_free_ajax_action_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `option-tree/includes/class-ot-settings.php:357` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/option-tree/includes/class-ot-settings.php
+++ b/option-tree/includes/class-ot-settings.php
@@ -357 +357 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<form method="post" action="' . esc_url_raw( str_replace( '&settings-updated=true', '', $_SERVER['REQUEST_URI'] ) ) . '">'; // phpcs:ignore
```

---

```
======================================
Round Summary

Target:          slider-hero
Version:         9.1.7
Finding:         path_traversal via fwrite
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 1
Root Cause:      fwrite( $f, "{$insertion}\n" ); // phpcs:ignore
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
