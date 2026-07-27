# Vulnerability Scan Report — `advanced-sermons` v3.7

- Generated: 2026-07-27 04:31:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `197a5272163a54559b9c111905c2f30690899f936d7051068658617a07701e40`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 9 |
| 🟢 likely_true_positive_dataflow | 8 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/admin-functions.php:67` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/admin-functions.php
+++ b/admin/admin-functions.php
@@ -67 +67 @@
+                    // FIX: esc_html( $single_term )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<option value='. $single_term->slug, $current_taxonomy == $single_term->slug ? ' selected="selected"' : '','>' . $single_term->name .' (' . $single_term->count .')</option>';
```

### 🟠 XSS — `include/templates/sections/archive-title.php:24` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/include/templates/sections/archive-title.php
+++ b/include/templates/sections/archive-title.php
@@ -24 +24 @@
+                    // FIX: esc_html( $asp_speaker_label )   /* or esc_attr / wp_kses_post depending on context */
                     <div class="sermon-title"><h1><?php _e( "$asp_speaker_label", 'advanced-sermons' ); ?>: <?php if(!empty($selected_speaker)) { echo $selected_speaker_name; } ?></h1></div>
```

### 🟠 XSS — `include/templates/sections/archive-title.php:27` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/include/templates/sections/archive-title.php
+++ b/include/templates/sections/archive-title.php
@@ -27 +27 @@
+                    // FIX: esc_html( $selected_series )   /* or esc_attr / wp_kses_post depending on context */
                     <div class="sermon-title"><h1><?php _e( 'Series', 'advanced-sermons' ) ?>: <?php if(!empty($selected_series)) { echo $selected_series_name;  } ?></h1></div>
```

### 🟠 XSS — `include/templates/sections/archive-title.php:30` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/include/templates/sections/archive-title.php
+++ b/include/templates/sections/archive-title.php
@@ -30 +30 @@
+                    // FIX: esc_html( $asp_topic_label )   /* or esc_attr / wp_kses_post depending on context */
                     <div class="sermon-title"><h1><?php _e( "$asp_topic_label", 'advanced-sermons' ); ?>: <?php if(!empty($selected_topics)) { echo $selected_topics_name;  } ?></h1></div>
```

### 🟠 XSS — `include/templates/sections/archive-title.php:33` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/include/templates/sections/archive-title.php
+++ b/include/templates/sections/archive-title.php
@@ -33 +33 @@
+                    // FIX: esc_html( $selected_book )   /* or esc_attr / wp_kses_post depending on context */
                     <div class="sermon-title"><h1><?php _e( "Book", 'advanced-sermons' ); ?>: <?php if(!empty($selected_book)) { echo $selected_book_name;  } ?></h1></div>
```

### 🟠 XSS — `include/templates/sections/sermon-filter.php:52` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/templates/sections/sermon-filter.php
+++ b/include/templates/sections/sermon-filter.php
@@ -52 +52 @@
+                        // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
                         echo "<option ".selected( $_REQUEST['order'], $value )." value='$value'>$label</option>";
```

### 🟠 XSS — `include/templates/template-functions.php:145` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/templates/template-functions.php
+++ b/include/templates/template-functions.php
@@ -145 +145 @@
+                // FIX: esc_html( $_REQUEST['sermon_speaker'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo "<option " . selected($_REQUEST['sermon_speaker'],
```

### 🟠 XSS — `include/templates/template-functions.php:184` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/templates/template-functions.php
+++ b/include/templates/template-functions.php
@@ -184 +184 @@
+                // FIX: esc_html( $_REQUEST['sermon_topics'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo "<option " . selected($_REQUEST['sermon_topics'],
```

### 🟠 XSS — `include/templates/template-functions.php:221` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/templates/template-functions.php
+++ b/include/templates/template-functions.php
@@ -221 +221 @@
+                // FIX: esc_html( $_REQUEST['sermon_series'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo "<option " . selected($_REQUEST['sermon_series'],
```

### 🟢 XSS — `admin/meta/sermon-details.php:138` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/meta/sermon-details.php
+++ b/admin/meta/sermon-details.php
@@ -138 +138 @@
+// FIX: esc_html( $sermonVideoType )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php selected($sermonVideoType, $key); ?> value="<?php echo $key; ?>"><?php echo $array['name']; ?></option>
```

### 🟢 XSS — `admin/meta/sermon-details.php:157` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/meta/sermon-details.php
+++ b/admin/meta/sermon-details.php
@@ -157 +157 @@
+// FIX: esc_html( $asp_check_video_youtube )   /* or esc_attr / wp_kses_post depending on context */
 <tr class="asp-single-video-type <?php echo $asp_check_video_youtube ? '' : 'asp-single-video-type-hidden'; ?>"
```

### 🟢 XSS — `admin/meta/sermon-details.php:172` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/meta/sermon-details.php
+++ b/admin/meta/sermon-details.php
@@ -172 +172 @@
+// FIX: esc_html( $asp_check_video_vimeo )   /* or esc_attr / wp_kses_post depending on context */
 <tr class="asp-single-video-type <?php echo $asp_check_video_vimeo ? '' : 'asp-single-video-type-hidden'; ?>"
```

### 🟢 XSS — `admin/meta/sermon-details.php:190` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/meta/sermon-details.php
+++ b/admin/meta/sermon-details.php
@@ -190 +190 @@
+// FIX: esc_html( $asp_check_video_facebook )   /* or esc_attr / wp_kses_post depending on context */
 <tr class="asp-pro-version asp-meta-box asp-single-video-type <?php echo $asp_check_video_facebook ? '' : 'asp-single-video-type-hidden'; ?>"
```

### 🟢 XSS — `admin/meta/sermon-details.php:206` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/meta/sermon-details.php
+++ b/admin/meta/sermon-details.php
@@ -206 +206 @@
+// FIX: esc_html( $asp_check_video_embed )   /* or esc_attr / wp_kses_post depending on context */
 <tr class="asp-pro-version asp-meta-box asp-single-video-type <?php echo $asp_check_video_embed ? '' : 'asp-single-video-type-hidden'; ?>"
```

### 🟢 XSS — `admin/meta/sermon-details.php:241` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/meta/sermon-details.php
+++ b/admin/meta/sermon-details.php
@@ -241 +241 @@
+// FIX: esc_html( $sermon_audio_embed )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea name="sermon_audio_embed" id="sermon_audio_embed"><?php echo $sermon_audio_embed; ?></textarea>
```

### 🟢 XSS — `include/templates/sections/video-template.php:79` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $url)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/templates/sections/video-template.php
+++ b/include/templates/sections/video-template.php
@@ -79 +79 @@
+// FIX: esc_html( $youtube_id )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="sermon-youtube-player"><iframe src="https://www.youtube.com/embed/' . $youtube_id . '?start=' . $start_time . '&rel=0" frameborder="0" allowfullscreen></iframe></div>';
```

### 🟢 XSS — `include/templates/sections/video-template.php:119` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $sermonfacebook)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/templates/sections/video-template.php
+++ b/include/templates/sections/video-template.php
@@ -119 +119 @@
+// FIX: esc_html( $sermonfacebook )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="fb-video" data-href=" ' . $sermonfacebook . '" data-allowfullscreen="true"></div>';
```

### 🟣 BROKEN_ACCESS_CONTROL — `include/templates/template-functions.php:556` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:asp_generate_sermons`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler asp_ajax_generate_sermons() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          advanced-sermons
Version:         3.7
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      18  FalsePositives(x-verified): 0
Root Cause:      echo '<option value='. $single_term->slug, $current_taxonomy == $single_term->sl
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
