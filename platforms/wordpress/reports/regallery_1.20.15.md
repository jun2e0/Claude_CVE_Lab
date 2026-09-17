# Vulnerability Scan Report — `regallery` v1.20.15

- Generated: 2026-09-17 23:08:51Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f56fb342a19e8e2a8b4597bb2cc7947febc6b101fe80e8abb24339c4b4629aae`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/gallery.php:535` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/gallery.php
+++ b/includes/gallery.php
@@ -535 +535 @@
+// FIX: json_decode($new_post_id) OR unserialize($new_post_id, ['allowed_classes' => false])
 add_post_meta($new_post_id, $meta_key, maybe_unserialize($meta_value));
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/gallery.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:reacg_save_gallery`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax save_gallery() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/gallery.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:reacg_get_images`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax meta_box_images() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/gallery.php:1109` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler save_gallery is [NO-GUARD | HIGH] with guard=wp_ajax_reacg_save_gallery and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `includes/gallery.php:1066` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/gallery.php
+++ b/includes/gallery.php
@@ -1066 +1066 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attachment_id = media_handle_upload(
```

### ⚫ XSS — `builders/divi/includes/REACGDivi5Module.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/builders/divi/includes/REACGDivi5Module.php
+++ b/builders/divi/includes/REACGDivi5Module.php
@@ -141 +141 @@
+         // FIX: esc_html( $gallery_id )   /* or esc_attr / wp_kses_post depending on context */
          data-gallery-timestamp="<?php echo esc_attr( get_post_meta( $gallery_id, 'gallery_timestamp', true ) ); ?>"
```

### ⚫ XSS — `builders/divi/includes/REACGDivi5Module.php:142` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/builders/divi/includes/REACGDivi5Module.php
+++ b/builders/divi/includes/REACGDivi5Module.php
@@ -142 +142 @@
+         // FIX: esc_html( $gallery_id )   /* or esc_attr / wp_kses_post depending on context */
          data-options-timestamp="<?php echo esc_attr( get_post_meta( $gallery_id, 'options_timestamp', true ) ); ?>"
```

### ⚫ XSS — `builders/divi/includes/REACGDivi5Module.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/builders/divi/includes/REACGDivi5Module.php
+++ b/builders/divi/includes/REACGDivi5Module.php
@@ -143 +143 @@
+         // FIX: esc_html( $gallery_id )   /* or esc_attr / wp_kses_post depending on context */
          data-gallery-id="<?php echo esc_attr( $gallery_id ); ?>"></div>
```

---

```
======================================
Round Summary

Target:          regallery
Version:         1.20.15
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 4
Root Cause:      add_post_meta($new_post_id, $meta_key, maybe_unserialize($meta_value));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
