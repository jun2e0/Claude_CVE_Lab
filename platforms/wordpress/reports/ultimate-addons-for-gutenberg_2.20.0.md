# Vulnerability Scan Report — `ultimate-addons-for-gutenberg` v2.20.0

- Generated: 2026-07-30 01:24:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fe0300130288917999288cc40fc7537116da7dfca65d49a3c508fd6bff2ee6cc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 8 |
| ⚫ likely_false_positive | 5 |

> Knowledge base has 10 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 XSS — `lib/gutenberg-templates/inc/content/ai-content.php:49` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/lib/gutenberg-templates/inc/content/ai-content.php
+++ b/lib/gutenberg-templates/inc/content/ai-content.php
@@ -49 +49 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 print_r( get_option( 'zipwp_user_business_details' ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-uagb-init-blocks.php:67` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:uagb_gf_shortcode`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler gf_shortcode() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['uagb_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-uagb-init-blocks.php:70` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:uagb_cf7_shortcode`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler cf7_shortcode() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['uagb_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-uagb-init-blocks.php:97` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:uagb_svg_confirmation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax confirm_svg_upload() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/gutenberg-templates/inc/content/ai-content.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ast-block-templates-ai-content`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_user_details() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/gutenberg-templates/inc/content/ai-content.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ast-block-templates-reset-business-details`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax reset_business_details() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `blocks-config/forms/class-uagb-forms.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:uagb_process_forms`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler process_forms() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['uagb_forms_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `blocks-config/post/class-uagb-post.php:54` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:uagb_post_pagination`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler post_pagination() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['uagb_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `blocks-config/post/class-uagb-post.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:uagb_get_posts`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler masonry_pagination() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['uagb_masonry_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ RCE — `lib/bsf-analytics/class-bsf-analytics-events.php:232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/lib/bsf-analytics/class-bsf-analytics-events.php
+++ b/lib/bsf-analytics/class-bsf-analytics-events.php
@@ -232 +232 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 call_user_func( $this->option_resolver['update'], $key, $value );
```

### ⚫ XSS — `blocks-config/image-gallery/class-spectra-image-gallery.php:1512` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/blocks-config/image-gallery/class-spectra-image-gallery.php
+++ b/blocks-config/image-gallery/class-spectra-image-gallery.php
@@ -1512 +1512 @@
+								// FIX: esc_html( $attr )   /* or esc_attr / wp_kses_post depending on context */
 								UAGBImageGalleryMasonry.init( <?php echo wp_json_encode( $attr ); ?>, '<?php echo esc_attr( $selector ); ?>', <?php echo wp_json_encode( $lightbox_settings ); ?>, <?php echo wp_json_encode( $thumbnail_settings ); ?> );
```

### ⚫ XSS — `blocks-config/image-gallery/class-spectra-image-gallery.php:1553` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/blocks-config/image-gallery/class-spectra-image-gallery.php
+++ b/blocks-config/image-gallery/class-spectra-image-gallery.php
@@ -1553 +1553 @@
+						// FIX: esc_html( $attr )   /* or esc_attr / wp_kses_post depending on context */
 						UAGBImageGalleryPagedGrid.init( <?php echo wp_json_encode( $attr ); ?>, '<?php echo esc_attr( $selector ); ?>', <?php echo wp_json_encode( $lightbox_settings ); ?>, <?php echo wp_json_encode( $thumbnail_settings ); ?> );
```

### ⚫ XSS — `blocks-config/image-gallery/class-spectra-image-gallery.php:1675` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/blocks-config/image-gallery/class-spectra-image-gallery.php
+++ b/blocks-config/image-gallery/class-spectra-image-gallery.php
@@ -1675 +1675 @@
+					// FIX: esc_html( $attr )   /* or esc_attr / wp_kses_post depending on context */
 					loadLightBoxImages( blockScope, lightboxSwiper, null, <?php echo wp_json_encode( $attr ); ?>, thumbnailSwiper );
```

### ⚫ XSS — `blocks-config/image-gallery/class-spectra-image-gallery.php:1699` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/blocks-config/image-gallery/class-spectra-image-gallery.php
+++ b/blocks-config/image-gallery/class-spectra-image-gallery.php
@@ -1699 +1699 @@
+					// FIX: esc_html( $attr )   /* or esc_attr / wp_kses_post depending on context */
 					const attr = <?php echo wp_json_encode( $attr ); ?>;
```

---

```
======================================
Round Summary

Target:          ultimate-addons-for-gutenberg
Version:         2.20.0
Finding:         xss via print_r
Status:          likely_true_positive_dataflow
Candidates:      9  FalsePositives(x-verified): 5
Root Cause:      print_r( get_option( 'zipwp_user_business_details' ) ); // phpcs:ignore WordPres
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
