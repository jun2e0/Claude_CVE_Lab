# Vulnerability Scan Report — `echo-knowledge-base` v17.211.0

- Generated: 2026-07-22 09:49:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `554b2416e73ddbf3e60ae31104d8bedc08378b7f08e263238be3b3428f69e3fc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 7 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 20 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 11 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/admin/pages/class-epkb-config-tools-page.php:2417` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/class-epkb-config-tools-page.php
+++ b/includes/admin/pages/class-epkb-config-tools-page.php
@@ -2417 +2417 @@
+				// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 				$output .= "  - Query vars: " . print_r( $GLOBALS['wp']->query_vars, true ) . "\n";
```

### 🟠 XSS — `includes/ai/rest/class-epkb-ai-rest-search-results-controller.php:315` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/rest/class-epkb-ai-rest-search-results-controller.php
+++ b/includes/ai/rest/class-epkb-ai-rest-search-results-controller.php
@@ -315 +315 @@
+			// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 			$message .= sprintf( __( 'Email: %s', 'echo-knowledge-base' ), $email ) . "\n\n";
```

### 🟠 XSS — `includes/ai/rest/class-epkb-ai-rest-search-results-controller.php:317` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/rest/class-epkb-ai-rest-search-results-controller.php
+++ b/includes/ai/rest/class-epkb-ai-rest-search-results-controller.php
@@ -317 +317 @@
+			// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 			$message .= sprintf( __( 'Search Query: %s', 'echo-knowledge-base' ), $query );
```

### 🟠 XSS — `includes/ai/rest/class-epkb-ai-rest-training-data-controller.php:694` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/rest/class-epkb-ai-rest-training-data-controller.php
+++ b/includes/ai/rest/class-epkb-ai-rest-training-data-controller.php
@@ -694 +694 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			return $this->create_rest_response( [], 404, new WP_Error( 'not_found', __( 'Training data not found', 'echo-knowledge-base' ), array( 'training_data_id' => $id ) ) );
```

### 🟠 XSS — `includes/ai/rest/class-epkb-ai-rest-training-data-controller.php:721` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/rest/class-epkb-ai-rest-training-data-controller.php
+++ b/includes/ai/rest/class-epkb-ai-rest-training-data-controller.php
@@ -721 +721 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			return $this->create_rest_response( [], 400, new WP_Error( 'content_not_available', __( 'Content preview is not available for this training data source.', 'echo-knowledge-base' ), array( 'training_data_id' => $id ) ) );
```

### 🟠 XSS — `includes/ai/rest/class-epkb-ai-rest-training-data-controller.php:729` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/rest/class-epkb-ai-rest-training-data-controller.php
+++ b/includes/ai/rest/class-epkb-ai-rest-training-data-controller.php
@@ -729 +729 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			return $this->create_rest_response( [], 404, new WP_Error( 'post_not_found', __( 'Original post not found. It may have been deleted.', 'echo-knowledge-base' ), array( 'training_data_id' => $id, 'post_id' => $post_id ) ) );
```

### 🟠 RCE — `includes/ai/rest/class-epkb-ai-rest-training-data-controller.php:1721` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/ai/rest/class-epkb-ai-rest-training-data-controller.php
+++ b/includes/ai/rest/class-epkb-ai-rest-training-data-controller.php
@@ -1721 +1721 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $note_id ) + allowlist
 		$note_id = call_user_func( $create_callable, $title, $content, $meta );
```

### 🟡 SSRF — `includes/ai/admin/class-epkb-ai-dashboard-tab.php:126` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ai/admin/class-epkb-ai-dashboard-tab.php
+++ b/includes/ai/admin/class-epkb-ai-dashboard-tab.php
@@ -126 +126 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟢 XSS — `includes/ai/analysis/class-epkb-ai-content-analysis-job-manager.php:47` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $analysis_type/$article_id)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/analysis/class-epkb-ai-content-analysis-job-manager.php
+++ b/includes/ai/analysis/class-epkb-ai-content-analysis-job-manager.php
@@ -47 +47 @@
+// FIX: esc_html( $error_message )   /* or esc_attr / wp_kses_post depending on context */
 $error_message = sprintf( __( 'Unexpected error in %1$s analysis: %2$s', 'echo-knowledge-base' ), $analysis_type, $e->getMessage() );
```

### 🟢 XSS — `includes/ai/analysis/class-epkb-ai-content-analysis-job-manager.php:246` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $post)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/analysis/class-epkb-ai-content-analysis-job-manager.php
+++ b/includes/ai/analysis/class-epkb-ai-content-analysis-job-manager.php
@@ -246 +246 @@
+// FIX: esc_html( $markdown )   /* or esc_attr / wp_kses_post depending on context */
 return new WP_Error( 'content_processing_failed', sprintf( __( 'Failed to process article content: %s', 'echo-knowledge-base' ), $markdown->get_error_message() ) );
```

### 🟢 XSS — `includes/ai/analysis/class-epkb-ai-content-analysis-job-manager.php:445` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $article_ids)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/analysis/class-epkb-ai-content-analysis-job-manager.php
+++ b/includes/ai/analysis/class-epkb-ai-content-analysis-job-manager.php
@@ -445 +445 @@
+// FIX: esc_html( $article_ids )   /* or esc_attr / wp_kses_post depending on context */
 return new WP_Error( 'invalid_article_ids', __( 'Invalid article IDs provided:', 'echo-knowledge-base' ) . ' ' . ( is_string( $article_ids ) ? $article_ids : gettype( $article_ids ) ) );
```

### 🟢 XSS — `includes/ai/analysis/class-epkb-ai-tags-usage.php:171` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $count)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/analysis/class-epkb-ai-tags-usage.php
+++ b/includes/ai/analysis/class-epkb-ai-tags-usage.php
@@ -171 +171 @@
+// FIX: esc_html( $issues[] )   /* or esc_attr / wp_kses_post depending on context */
 $issues[] = sprintf( __( 'Too few tags (%1$d). Recommended: %2$d-%3$d tags', 'echo-knowledge-base' ), $count, self::MIN_TAGS, self::MAX_TAGS );
```

### 🟢 XSS — `includes/ai/analysis/class-epkb-ai-tags-usage.php:175` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $count)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/analysis/class-epkb-ai-tags-usage.php
+++ b/includes/ai/analysis/class-epkb-ai-tags-usage.php
@@ -175 +175 @@
+// FIX: esc_html( $issues[] )   /* or esc_attr / wp_kses_post depending on context */
 $issues[] = sprintf( __( 'Too many tags (%1$d). Recommended: %2$d-%3$d tags', 'echo-knowledge-base' ), $count, self::MIN_TAGS, self::MAX_TAGS );
```

### 🟢 XSS — `includes/ai/analysis/class-epkb-ai-tags-usage.php:317` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $kb_category_count)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/analysis/class-epkb-ai-tags-usage.php
+++ b/includes/ai/analysis/class-epkb-ai-tags-usage.php
@@ -317 +317 @@
+// FIX: esc_html( $issues[] )   /* or esc_attr / wp_kses_post depending on context */
 $issues[] = __( 'No KB categories assigned', 'echo-knowledge-base' );
```

### 🟢 XSS — `includes/ai/analysis/class-epkb-ai-tags-usage.php:321` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $kb_category_count)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/analysis/class-epkb-ai-tags-usage.php
+++ b/includes/ai/analysis/class-epkb-ai-tags-usage.php
@@ -321 +321 @@
+// FIX: esc_html( $issues[] )   /* or esc_attr / wp_kses_post depending on context */
 $issues[] = sprintf( __( 'Too many KB categories (%d). Consider 1-3 categories', 'echo-knowledge-base' ), $kb_category_count );
```

### 🟢 XSS — `includes/ai/config/class-epkb-ai-config-base.php:264` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $config)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/config/class-epkb-ai-config-base.php
+++ b/includes/ai/config/class-epkb-ai-config-base.php
@@ -264 +264 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 return new WP_Error( 'validation_failed', sprintf( __( 'Validation failed for %1$s: %2$s', 'echo-knowledge-base' ), $field_label, $error_message ) );
```

### 🟢 XSS — `includes/ai/config/class-epkb-ai-training-data-config-specs.php:130` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $collection_id)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/config/class-epkb-ai-training-data-config-specs.php
+++ b/includes/ai/config/class-epkb-ai-training-data-config-specs.php
@@ -130 +130 @@
+// FIX: esc_html( $collection_id )   /* or esc_attr / wp_kses_post depending on context */
 return new WP_Error( 'collection_not_found', sprintf( __( 'Collection %d does not exist', 'echo-knowledge-base' ), $collection_id ) );
```

### 🟢 XSS — `includes/ai/config/class-epkb-ai-training-data-config-specs.php:369` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $collection_id)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/config/class-epkb-ai-training-data-config-specs.php
+++ b/includes/ai/config/class-epkb-ai-training-data-config-specs.php
@@ -369 +369 @@
+// FIX: esc_html( $collection_id )   /* or esc_attr / wp_kses_post depending on context */
 return new WP_Error( 'collection_not_found', sprintf( __( 'Collection %d does not exist', 'echo-knowledge-base' ), $collection_id ) );
```

### 🟢 XSS — `includes/ai/rest/class-epkb-ai-rest-admin-controller.php:225` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/rest/class-epkb-ai-rest-admin-controller.php
+++ b/includes/ai/rest/class-epkb-ai-rest-admin-controller.php
@@ -225 +225 @@
+// FIX: esc_html( $widget_result )   /* or esc_attr / wp_kses_post depending on context */
 'message' => sprintf( __( 'Error saving settings: %s', 'echo-knowledge-base' ), $widget_result->get_error_message() )
```

### 🟢 XSS — `includes/ai/rest/class-epkb-ai-rest-chat-controller.php:540` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/rest/class-epkb-ai-rest-chat-controller.php
+++ b/includes/ai/rest/class-epkb-ai-rest-chat-controller.php
@@ -540 +540 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 return $this->create_rest_response( array( 'message' => sprintf( __( '%d conversations deleted successfully.', 'echo-knowledge-base' ), $result ), 'deleted' => $result ) );
```

### 🟢 XSS — `includes/ai/rest/class-epkb-ai-rest-chat-controller.php:559` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/rest/class-epkb-ai-rest-chat-controller.php
+++ b/includes/ai/rest/class-epkb-ai-rest-chat-controller.php
@@ -559 +559 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 return $this->create_rest_response( array( 'message' => sprintf( __( '%d conversations archived successfully.', 'echo-knowledge-base' ), $result ), 'archived' => $result ) );
```

### 🟢 XSS — `includes/ai/rest/class-epkb-ai-rest-chat-controller.php:578` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/rest/class-epkb-ai-rest-chat-controller.php
+++ b/includes/ai/rest/class-epkb-ai-rest-chat-controller.php
@@ -578 +578 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 return $this->create_rest_response( array( 'message' => sprintf( __( '%d conversations restored successfully.', 'echo-knowledge-base' ), $result ), 'unarchived' => $result ) );
```

### 🟢 XSS — `includes/ai/rest/class-epkb-ai-rest-content-analysis-controller.php:1316` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/rest/class-epkb-ai-rest-content-analysis-controller.php
+++ b/includes/ai/rest/class-epkb-ai-rest-content-analysis-controller.php
@@ -1316 +1316 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 return $this->create_rest_response( array( 'success' => true, 'message' => __( 'Tag added successfully', 'echo-knowledge-base' ), 'tag_id' => $term_id ) );
```

### 🟢 XSS — `includes/ai/rest/class-epkb-ai-rest-search-controller.php:198` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/rest/class-epkb-ai-rest-search-controller.php
+++ b/includes/ai/rest/class-epkb-ai-rest-search-controller.php
@@ -198 +198 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 return $this->create_rest_response( array( 'message' => sprintf( __( '%d search conversations deleted successfully.', 'echo-knowledge-base' ), $result ), 'deleted' => $result ) );
```

### 🟢 XSS — `includes/ai/rest/class-epkb-ai-rest-training-data-controller.php:663` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/rest/class-epkb-ai-rest-training-data-controller.php
+++ b/includes/ai/rest/class-epkb-ai-rest-training-data-controller.php
@@ -663 +663 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 $message = sprintf( __( 'Deleted %1$d items, %2$d failed', 'echo-knowledge-base' ), $results['deleted'], $results['failed'] );
```

### 🟢 XSS — `includes/ai/rest/class-epkb-ai-rest-training-data-controller.php:1745` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ai/rest/class-epkb-ai-rest-training-data-controller.php
+++ b/includes/ai/rest/class-epkb-ai-rest-training-data-controller.php
@@ -1745 +1745 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 return $this->create_rest_response( array( 'success' => true, 'message' => __( 'Note created successfully', 'echo-knowledge-base' ), 'note_id' => $note_id ) );
```

### 🟢 RCE — `includes/ai/rest/class-epkb-ai-rest-training-data-controller.php:1779` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/ai/rest/class-epkb-ai-rest-training-data-controller.php
+++ b/includes/ai/rest/class-epkb-ai-rest-training-data-controller.php
@@ -1779 +1779 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 $result = call_user_func( $update_callable, $note_id, $update_data );
```

### 🟢 XSS — `includes/system/class-epkb-admin-ui-access.php:64` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $post)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/system/class-epkb-admin-ui-access.php
+++ b/includes/system/class-epkb-admin-ui-access.php
@@ -64 +64 @@
+// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 return new WP_Error( 'post_not_published', sprintf( __( 'Post is not published (current status: %s)', 'echo-knowledge-base' ), $post->post_status ) );
```

### 🔵 LFI — `includes/admin/kb-configuration/class-epkb-export-import.php:175` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/kb-configuration/class-epkb-export-import.php
+++ b/includes/admin/kb-configuration/class-epkb-export-import.php
@@ -175 +175 @@
+		// FIX: use an allowlist; validate_file($import_data_file) and restrict to a known base dir
 		$import_data_file = file_get_contents( $safe_file_tmp_name );
```

### ⚪ XSS — `includes/ai/rest/class-epkb-ai-rest-training-data-controller.php:1025` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/ai/rest/class-epkb-ai-rest-training-data-controller.php
+++ b/includes/ai/rest/class-epkb-ai-rest-training-data-controller.php
@@ -1025 +1025 @@
+					// FIX: esc_html( $title )   /* or esc_attr / wp_kses_post depending on context */
 					$title = __( 'Untitled', 'echo-knowledge-base' ) . ' ' . $post->ID;
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-epkb-admin-notices.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:epkb_dismiss_ongoing_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_ongoing_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/system/class-epkb-delete-kb.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:epkb_delete_all_kb_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax delete_all_kb_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/system/class-epkb-reset.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:epkb_reset_sequence`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax reset_articles_and_categories_sequence() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/faqs/class-epkb-faqs-ctrl.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:epkb_save_faq`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_faq() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/faqs/class-epkb-faqs-ctrl.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:epkb_delete_faq`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax delete_faq() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/kb-configuration/class-epkb-kb-config-controller.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:epkb_wpml_enable`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpml_enable() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/kb-configuration/class-epkb-kb-config-controller.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eckb_update_category_slug_parameter`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_category_slug_param() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/kb-configuration/class-epkb-kb-config-controller.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eckb_update_tag_slug_parameter`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_tag_slug_param() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/quizzes/class-epkb-quizzes-ctrl.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:epkb_delete_quiz`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax delete_quiz() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/settings/class-epkb-setup-steps.php:368` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:epkb_reset_setup_steps`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_reset_setup_steps() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/wizard/class-epkb-kb-wizard-cntrl.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:epkb_apply_setup_wizard_changes`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax apply_setup_wizard_changes() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/pages/class-epkb-config-tools-page.php:1417` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/class-epkb-config-tools-page.php
+++ b/includes/admin/pages/class-epkb-config-tools-page.php
@@ -1417 +1417 @@
+			// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 			$output .= esc_html__( 'Error Log:', 'echo-knowledge-base' );
```

### ⚫ XSS — `includes/admin/pages/class-epkb-config-tools-page.php:1437` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/class-epkb-config-tools-page.php
+++ b/includes/admin/pages/class-epkb-config-tools-page.php
@@ -1437 +1437 @@
+		// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 		$output .= esc_html__( 'Simple Error Log', 'echo-knowledge-base' ) . ':';
```

### ⚫ XSS — `includes/class-epkb-core-utilities.php:1504` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-epkb-core-utilities.php
+++ b/includes/class-epkb-core-utilities.php
@@ -1504 +1504 @@
+				// FIX: esc_html( $redirect_url )   /* or esc_attr / wp_kses_post depending on context */
 				<option data-plugin="core" value="<?php echo empty( $redirect_url ) ? esc_attr( $one_kb_id ) : 'closed'; ?>"<?php echo empty( $redirect_url ) ? '' : ' data-target="' . esc_url( $redirect_url ) . '"'; ?> <?php echo esc_attr( $active ); ?>><?php
```

### ⚫ XSS — `includes/class-epkb-core-utilities.php:1511` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-epkb-core-utilities.php
+++ b/includes/class-epkb-core-utilities.php
@@ -1511 +1511 @@
+				// FIX: esc_html( $_GET['archived-kbs'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option data-plugin="core" value="archived"<?php echo isset( $_GET['archived-kbs'] ) ? ' selected' : ''; ?>><?php esc_html_e( 'View Archived KBs', 'echo-knowledge-base' ); ?></option>  <?php
```

### ⚫ XSS — `includes/features/layouts/class-epkb-layout-article-sidebar.php:314` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/features/layouts/class-epkb-layout-article-sidebar.php
+++ b/includes/features/layouts/class-epkb-layout-article-sidebar.php
@@ -314 +314 @@
+						// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 						echo esc_html( $this->kb_config['sidebar_show_all_articles_msg'] ). ' (' . esc_html( $article_num - $nof_articles_displayed ) . ')' ; ?>
```

---

```
======================================
Round Summary

Target:          echo-knowledge-base
Version:         17.211.0
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      41  FalsePositives(x-verified): 5
Root Cause:      $output .= "  - Query vars: " . print_r( $GLOBALS['wp']->query_vars, true ) . "\
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
