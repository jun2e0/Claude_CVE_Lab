# Vulnerability Scan Report — `advanced-faq-manager` v1.5.5

- Generated: 2026-07-28 08:21:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cb2f816738a29cce137d4a05cc87de70bbeb665c9965326b036f992a37b97233`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 7 |

## Cross-verified false positives

### ⚫ XSS — `includes/public/class-thfaqf-public.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public/class-thfaqf-public.php
+++ b/includes/public/class-thfaqf-public.php
@@ -104 +104 @@
+             	// FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
              	<div class="<?php echo esc_attr('thfaqf-tab-id_' . $post_id); ?> thfaqf-tabcontent-wrapper  <?php echo esc_attr($faq_index1 != 1 ? 'thfaqf-hide' : ''); ?>">
```

### ⚫ XSS — `includes/public/class-thfaqf-public.php:140` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public/class-thfaqf-public.php
+++ b/includes/public/class-thfaqf-public.php
@@ -140 +140 @@
+				// FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
 				<div class="<?php echo 'thfaqf-tab-id_'.esc_attr($post_id); ?> thfaqf-tabcontent-wrapper thfaqf-tabcontent  <?php echo $faq_index != 1 ? 'thfaqf-hide' : ''; ?>">
```

### ⚫ XSS — `includes/public/class-thfaqf-public.php:212` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public/class-thfaqf-public.php
+++ b/includes/public/class-thfaqf-public.php
@@ -212 +212 @@
+			// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 			echo $type == 'faq' ? '<h3 class="thfaqf-faq-list-title">'.esc_html(get_the_title($post_id)).'</h3>' : '';
```

### ⚫ XSS — `includes/public/class-thfaqf-public.php:278` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public/class-thfaqf-public.php
+++ b/includes/public/class-thfaqf-public.php
@@ -278 +278 @@
+		// FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="thfaqf-faq-item-<?php echo esc_attr($post_id.'_'.$key); ?>" class="thfaqf-faq-item  thfaqf-faq-item-<?php echo esc_attr($post_id); ?>  <?php echo esc_attr($display_none).' '.esc_attr($item_wrapper_class).' thfaqf-post-id-'.esc_attr($post_id); ?> thfaqf-count-dsply-setngs" style="<?php echo esc_attr($item_wrapper_style); ?>" >
```

### ⚫ XSS — `includes/public/class-thfaqf-public.php:293` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public/class-thfaqf-public.php
+++ b/includes/public/class-thfaqf-public.php
@@ -293 +293 @@
+				// FIX: esc_html( $enable_like_dislike )   /* or esc_attr / wp_kses_post depending on context */
 				echo $enable_like_dislike == true ? wp_kses_post($this->like_option($post_id,$key,$like_user_ids,$dislike_user_ids,$user_id)) : '';
```

### ⚫ XSS — `includes/public/class-thfaqf-public.php:647` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public/class-thfaqf-public.php
+++ b/includes/public/class-thfaqf-public.php
@@ -647 +647 @@
+			// FIX: esc_html( $user_login )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_attr($user_login); ?>" data-user_id="<?php echo esc_attr($user_id); ?>" class="thfaq-thums-up" data-_wp_thfaqld_nonce="<?php echo esc_attr(wp_create_nonce('thfaqld_nonce'));?>" data-post_id="<?php echo esc_attr($post_id);?>" data-uid="<?php echo esc_attr($key);?>" data-value="like" data-action="like_dislike_option"><i style="<?php echo esc_attr($l_color); ?>" class="thfaq-icomoon icon-thumb_up_alt"></i></a>
```

### ⚫ XSS — `includes/public/class-thfaqf-public.php:649` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public/class-thfaqf-public.php
+++ b/includes/public/class-thfaqf-public.php
@@ -649 +649 @@
+			// FIX: esc_html( $user_login )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_attr($user_login); ?>" data-user_id="<?php echo esc_attr($user_id); ?>" class="thfaq-thums-down" data-post_id="<?php echo esc_attr($post_id);?>" data-_wp_thfaqld_nonce="<?php echo esc_attr(wp_create_nonce('thfaqld_nonce'));?>" data-uid="<?php echo esc_attr($key);?>" data-value="dislike"  data-action="like_dislike_option"><span class="th-dislike-img"><i style="<?php echo esc_attr($d_color); ?>" class="thfaq-icomoon icon-thumb_down"></i></span></a>
```

---

```
======================================
Round Summary

Target:          advanced-faq-manager
Version:         1.5.5
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 7
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
