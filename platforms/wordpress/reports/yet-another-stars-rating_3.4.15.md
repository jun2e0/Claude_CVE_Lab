# Vulnerability Scan Report — `yet-another-stars-rating` v3.4.15

- Generated: 2026-08-02 07:55:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0c1f5e7188917c87c173446163e666aa53a2f10a6f0ecf9c262703952e484c36`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 7 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 SQLI — `includes/classes/YasrDB.php:434` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $atts)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/classes/YasrDB.php
+++ b/includes/classes/YasrDB.php
@@ -434 +434 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $query_results )   /* never interpolate raw */
 $query_results = $wpdb->get_results($query);
```

### 🟢 SQLI — `includes/classes/YasrDB.php:486` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $atts/$ranking)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/classes/YasrDB.php
+++ b/includes/classes/YasrDB.php
@@ -486 +486 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $query_results )   /* never interpolate raw */
 $query_results = $wpdb->get_results($query);
```

### 🟢 SQLI — `includes/classes/YasrDB.php:684` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $ranking/$set_id/$sql_atts)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/classes/YasrDB.php
+++ b/includes/classes/YasrDB.php
@@ -684 +684 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $query_results )   /* never interpolate raw */
 $query_results = $wpdb->get_results($query);
```

### 🟢 XSS — `includes/classes/YasrLastRatingsWidget.php:356` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/includes/classes/YasrLastRatingsWidget.php
+++ b/includes/classes/YasrLastRatingsWidget.php
@@ -356 +356 @@
+// FIX: esc_html( $nonce_response )   /* or esc_attr / wp_kses_post depending on context */
 die($nonce_response);
```

### 🟢 XSS — `includes/shortcodes/classes/YasrShortcodesAjax.php:139` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/includes/shortcodes/classes/YasrShortcodesAjax.php
+++ b/includes/shortcodes/classes/YasrShortcodesAjax.php
@@ -139 +139 @@
+// FIX: esc_html( $nonce_response )   /* or esc_attr / wp_kses_post depending on context */
 die($nonce_response);
```

### 🟢 XSS — `includes/shortcodes/classes/YasrShortcodesAjax.php:392` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/includes/shortcodes/classes/YasrShortcodesAjax.php
+++ b/includes/shortcodes/classes/YasrShortcodesAjax.php
@@ -392 +392 @@
+// FIX: esc_html( $nonce_response )   /* or esc_attr / wp_kses_post depending on context */
 die ($nonce_response);
```

### 🟢 XSS — `includes/shortcodes/classes/YasrShortcodesAjax.php:687` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $source)]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/includes/shortcodes/classes/YasrShortcodesAjax.php
+++ b/includes/shortcodes/classes/YasrShortcodesAjax.php
@@ -687 +687 @@
+// FIX: esc_html( $nonce_response )   /* or esc_attr / wp_kses_post depending on context */
 die ($nonce_response);
```

### ⚪ XSS — `includes/shortcodes/classes/YasrShortcodesAjax.php:97` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/shortcodes/classes/YasrShortcodesAjax.php
+++ b/includes/shortcodes/classes/YasrShortcodesAjax.php
@@ -97 +97 @@
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
             echo $this->vvReturnResponse($post_id, $rating, $result_insert_log);
```

## Cross-verified false positives

### ⚫ XSS — `admin/settings/classes/YasrImportRatingPlugins.php:969` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings/classes/YasrImportRatingPlugins.php
+++ b/admin/settings/classes/YasrImportRatingPlugins.php
@@ -969 +969 @@
+            // FIX: esc_html( $id_nonce )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" id="<?php echo esc_attr($id_nonce)?>" value="<?php echo esc_attr($nonce) ?>">
```

### ⚫ XSS — `admin/settings/classes/YasrSettingsRankings.php:471` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings/classes/YasrSettingsRankings.php
+++ b/admin/settings/classes/YasrSettingsRankings.php
@@ -471 +471 @@
+        // FIX: esc_html( $full_shortcode )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode(do_shortcode(wp_kses_post($full_shortcode)));
```

---

```
======================================
Round Summary

Target:          yet-another-stars-rating
Version:         3.4.15
Finding:         sqli via wpdb->get_results
Status:          likely_true_positive_dataflow
Candidates:      8  FalsePositives(x-verified): 2
Root Cause:      $query_results = $wpdb->get_results($query);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
