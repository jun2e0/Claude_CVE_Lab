# Vulnerability Scan Report — `vidshop-for-woocommerce` v1.10.1

- Generated: 2026-12-13 00:48:44Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3e3f3e66ff635d75aab1113149e5fedc440824d5f7c726cf99ef94319ad7cd90`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/integrations/divi/class-preview-frame.php:143` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $shortcode)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/integrations/divi/class-preview-frame.php
+++ b/includes/integrations/divi/class-preview-frame.php
@@ -143 +143 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Shortcode output, escaped by its renderer.
```

### 🟢 XXE — `includes/rest-api/v1/class-videos-controller.php:749` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XXE candidate via dataflow [multi-hop]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/includes/rest-api/v1/class-videos-controller.php
+++ b/includes/rest-api/v1/class-videos-controller.php
@@ -749 +749 @@
+// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 $video->load(
```

### 🟢 XXE — `includes/rest-api/v1/class-videos-controller.php:850` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XXE candidate via dataflow [multi-hop]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/includes/rest-api/v1/class-videos-controller.php
+++ b/includes/rest-api/v1/class-videos-controller.php
@@ -850 +850 @@
+// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 $video->load(
```

## Cross-verified false positives

### ⚫ SQLI — `includes/rest-api/v1/class-products-controller.php:331` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/rest-api/v1/class-products-controller.php
+++ b/includes/rest-api/v1/class-products-controller.php
@@ -331 +331 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $found )   /* never interpolate raw */
 		$found = $wpdb->get_var( $wpdb->prepare( "SELECT 1 FROM {$table} WHERE video_id = %d AND product_id = %d LIMIT 1", $video_id, $product_id ) );
```

---

```
======================================
Round Summary

Target:          vidshop-for-woocommerce
Version:         1.10.1
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      echo $html; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
