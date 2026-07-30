# Vulnerability Scan Report — `easy-testimonial-rotator` v1.0.28

- Generated: 2026-07-30 00:43:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d679fe10762fa34f83863f9574f19a82bfae53bf748d150d425b1a6dd8fbc56b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 5 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `easy-testimonial-rotator.php:5388` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/easy-testimonial-rotator.php
+++ b/easy-testimonial-rotator.php
@@ -5388 +5388 @@
+// FIX: sanitize_file_name( basename( $uploaded['file'] ) ) + base-dir containment check
 @unlink( $uploaded['file'] );
```

### 🟢 PATH_TRAVERSAL — `easy-testimonial-rotator.php:5405` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/easy-testimonial-rotator.php
+++ b/easy-testimonial-rotator.php
@@ -5405 +5405 @@
+// FIX: sanitize_file_name( basename( $uploaded['file'] ) ) + base-dir containment check
 @copy( $uploaded['file'], $plugin_folder . '/' . $image_name );
```

### 🔵 FILE_UPLOAD — `easy-testimonial-rotator.php:5368` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/easy-testimonial-rotator.php
+++ b/easy-testimonial-rotator.php
@@ -5368 +5368 @@
+    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
     $uploaded = wp_handle_upload( $file, array( 'test_form' => false, 'mimes' => $allowed_mime_types ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `easy-testimonial-rotator.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:etr_get_new_captcha`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler etr_get_new_captcha_callback() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['vNonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `easy-testimonial-rotator.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:etr_save_testimonial`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler etr_save_testimonial_callback() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['SubmitNonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `easy-testimonial-rotator.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:etr_upload_photo`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler etr_upload_photo_callback() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `easy-testimonial-rotator.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:etr_save_testimonial`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax etr_save_testimonial_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `easy-testimonial-rotator.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:etr_upload_photo`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax etr_upload_photo_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `easy-testimonial-rotator.php:1346` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/easy-testimonial-rotator.php
+++ b/easy-testimonial-rotator.php
@@ -1346 +1346 @@
+															// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 															<input type="hidden" name="sliderid" id="sliderid" value="<?php echo intval( $_GET['id'] ); ?>" />
```

### ⚫ XSS — `easy-testimonial-rotator.php:2282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/easy-testimonial-rotator.php
+++ b/easy-testimonial-rotator.php
@@ -2282 +2282 @@
+															// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 															<input type="hidden" name="sliderid" id="sliderid" value="<?php echo intval( $_GET['id'] ); ?>" />
```

### ⚫ XSS — `easy-testimonial-rotator.php:3485` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/easy-testimonial-rotator.php
+++ b/easy-testimonial-rotator.php
@@ -3485 +3485 @@
+						   // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 						   <input type="hidden" name="imageid" id="imageid" value="<?php echo intval( $_GET['id'] ); ?>">
```

---

```
======================================
Round Summary

Target:          easy-testimonial-rotator
Version:         1.0.28
Finding:         path_traversal via unlink
Status:          likely_true_positive_dataflow
Candidates:      8  FalsePositives(x-verified): 3
Root Cause:      @unlink( $uploaded['file'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
