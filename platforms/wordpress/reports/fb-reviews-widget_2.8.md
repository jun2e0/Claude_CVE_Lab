# Vulnerability Scan Report — `fb-reviews-widget` v2.8

- Generated: 2026-07-23 05:16:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2f94688bb46edf8c4dcdc8e204df4fb3f15224a65432aa73a79d9388113e4b7f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/class-feed-ajax.php:35` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-feed-ajax.php
+++ b/includes/class-feed-ajax.php
@@ -35 +35 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->view->render($feed->ID, $businesses, $reviews, $options, true);
```

## Cross-verified false positives

### ⚫ XSS — `includes/class-builder-page.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-builder-page.php
+++ b/includes/class-builder-page.php
@@ -76 +76 @@
+                // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" id="{slg}_current_url" name="<?php echo Post_Types::FEED_POST_TYPE; ?>[current_url]" value="<?php echo esc_url(home_url($_SERVER['REQUEST_URI'])); ?>">
```

### ⚫ XSS — `includes/class-plugin-overview-ajax.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-plugin-overview-ajax.php
+++ b/includes/class-plugin-overview-ajax.php
@@ -25 +25 @@
+        // FIX: esc_html( $overview )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode($overview);
```

---

```
======================================
Round Summary

Target:          fb-reviews-widget
Version:         2.8
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      echo $this->view->render($feed->ID, $businesses, $reviews, $options, true);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
