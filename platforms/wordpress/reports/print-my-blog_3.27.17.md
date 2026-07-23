# Vulnerability Scan Report — `print-my-blog` v3.27.17

- Generated: 2026-07-23 04:35:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c786a87ed3ebc48f5f541a908464bde3117f9c10e2c3e8181a3d476233d31661`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 3 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `src/PrintMyBlog/controllers/Admin.php:684` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/src/PrintMyBlog/controllers/Admin.php
+++ b/src/PrintMyBlog/controllers/Admin.php
@@ -684 +684 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         } elseif ( isset( $_GET['page'] ) && $_GET['page'] === 'print-my-blog-projects' ) {
```

### 🟠 XSS — `src/PrintMyBlog/controllers/Admin.php:1467` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/src/PrintMyBlog/controllers/Admin.php
+++ b/src/PrintMyBlog/controllers/Admin.php
@@ -1467 +1467 @@
+        // FIX: esc_html( $project_generation )   /* or esc_attr / wp_kses_post depending on context */
         $project_generation->addDirtyReason( 'design_change', __( 'You have customized this design', 'print-my-blog' ) );
```

### 🟠 XSS — `src/PrintMyBlog/controllers/Admin.php:1720` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/src/PrintMyBlog/controllers/Admin.php
+++ b/src/PrintMyBlog/controllers/Admin.php
@@ -1720 +1720 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         if ( isset( $_GET['page'] ) && $_GET['page'] === 'print-my-blog-projects-account' ) {
```

### 🟢 XSS — `inc/internal_functions.php:320` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $max_nesting/$project)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/internal_functions.php
+++ b/inc/internal_functions.php
@@ -320 +320 @@
+// FIX: esc_html( $template )   /* or esc_attr / wp_kses_post depending on context */
 echo pmb_section_template_selector( $template, $project );
```

### 🟢 XSS — `inc/internal_functions.php:327` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $max_nesting/$project)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/internal_functions.php
+++ b/inc/internal_functions.php
@@ -327 +327 @@
+// FIX: esc_html( $depth )   /* or esc_attr / wp_kses_post depending on context */
 echo ( $depth < $max_nesting ? 'pmb-sortable' : 'pmb-sortable-inactive' );
```

### 🟢 XSS — `src/PrintMyBlog/controllers/Admin.php:1093` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/src/PrintMyBlog/controllers/Admin.php
+++ b/src/PrintMyBlog/controllers/Admin.php
@@ -1093 +1093 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 $this->notification_manager->addTextNotificationForCurrentUser( OneTimeNotification::TYPE_SUCCESS, sprintf( __( 'Design "%s" successfully saved.', 'print-my-blog' ), $design->getWpPost()->post_title ) );
```

### 🔵 XSS — `src/PrintMyBlog/controllers/Admin.php:1121` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/PrintMyBlog/controllers/Admin.php
+++ b/src/PrintMyBlog/controllers/Admin.php
@@ -1121 +1121 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         $this->notification_manager->addTextNotificationForCurrentUser( OneTimeNotification::TYPE_SUCCESS, sprintf( __( '%1$s is now the default design the %2$s on all new projects.', 'print-my-blog' ), $design->getWpPost()->post_title, $format->title() ) );
```

### 🔵 XSS — `src/PrintMyBlog/controllers/Admin.php:1385` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/PrintMyBlog/controllers/Admin.php
+++ b/src/PrintMyBlog/controllers/Admin.php
@@ -1385 +1385 @@
+            // FIX: esc_html( $project_generation )   /* or esc_attr / wp_kses_post depending on context */
             $project_generation->addDirtyReason( 'content_update', __( 'The content in your project has changed', 'print-my-blog' ) );
```

### 🔵 XSS — `src/PrintMyBlog/controllers/Admin.php:1511` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/PrintMyBlog/controllers/Admin.php
+++ b/src/PrintMyBlog/controllers/Admin.php
@@ -1511 +1511 @@
+        // FIX: esc_html( $project_generation )   /* or esc_attr / wp_kses_post depending on context */
         $project_generation->addDirtyReason( 'design_change', __( 'You changed the design', 'print-my-blog' ) );
```

### ⚪ XSS — `src/PrintMyBlog/controllers/Admin.php:1880` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/PrintMyBlog/controllers/Admin.php
+++ b/src/PrintMyBlog/controllers/Admin.php
@@ -1880 +1880 @@
+                        // FIX: esc_html( $format )   /* or esc_attr / wp_kses_post depending on context */
                         'title' => sprintf( __( 'Generate %s', 'print-my-blog' ), $format->title() ),
```

### ⚪ XSS — `src/PrintMyBlog/controllers/Admin.php:1881` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/PrintMyBlog/controllers/Admin.php
+++ b/src/PrintMyBlog/controllers/Admin.php
@@ -1881 +1881 @@
+                        // FIX: esc_html( $concise_text )   /* or esc_attr / wp_kses_post depending on context */
                         'text'  => ( $concise_text ? $format->title() : sprintf( __( 'Generate %s', 'print-my-blog' ), $format->title() ) ),
```

## Cross-verified false positives

### ⚫ XSS — `freemius/includes/class-freemius.php:25423` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/class-freemius.php
+++ b/freemius/includes/class-freemius.php
@@ -25423 +25423 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `freemius/templates/contact.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/templates/contact.php
+++ b/freemius/templates/contact.php
@@ -83 +83 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### ⚫ XSS — `src/PrintMyBlog/compatibility/plugins/Wpml.php:626` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/PrintMyBlog/compatibility/plugins/Wpml.php
+++ b/src/PrintMyBlog/compatibility/plugins/Wpml.php
@@ -626 +626 @@
+                    // FIX: esc_html( $language_code )   /* or esc_attr / wp_kses_post depending on context */
                     <span style="margin-right:5px; padding-left: 5px; padding-right:5px; padding-bottom:3px; color:white; background-color:green; border-radius:4px;"><?php echo esc_html($language_code); ?></span>
```

### ⚫ XSS — `src/PrintMyBlog/controllers/Admin.php:1917` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/PrintMyBlog/controllers/Admin.php
+++ b/src/PrintMyBlog/controllers/Admin.php
@@ -1917 +1917 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         return '<a href="' . esc_url( $this->getGeneratePostProjectUrl( $post_id, $format->slug() ) ) . '" ' . $css_attr . '>' . sprintf( __( 'Generate %s', 'print-my-blog' ), $format->title() ) . '</a>';
```

---

```
======================================
Round Summary

Target:          print-my-blog
Version:         3.27.17
Finding:         xss via print
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 4
Root Cause:      } elseif ( isset( $_GET['page'] ) && $_GET['page'] === 'print-my-blog-projects' 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
