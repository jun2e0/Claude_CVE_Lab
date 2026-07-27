# Vulnerability Scan Report — `fv-all-in-one-seo-pack` v1.9.7

- Generated: 2026-07-27 11:12:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `87e576118004dd7f96733185d957586cbcafb193a8e63bf85c9fc69e438784bb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 4 |

## Findings (candidates / confirmed)

### 🟢 XSS — `fv-events.php:41` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/fv-events.php
+++ b/fv-events.php
@@ -41 +41 @@
+// FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
 echo get_post_meta($post_id, '_fv_event_date', true);
```

### 🔵 SQLI — `fv_simpler_seo.class.php:3204` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/fv_simpler_seo.class.php
+++ b/fv_simpler_seo.class.php
@@ -3204 +3204 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $seo_titles )   /* never interpolate raw */
         $seo_titles = $wpdb->get_results(
```

### ⚪ XSS — `fv_simpler_seo.class.php:3677` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/fv_simpler_seo.class.php
+++ b/fv_simpler_seo.class.php
@@ -3677 +3677 @@
+  // FIX: esc_html( $title )   /* or esc_attr / wp_kses_post depending on context */
   <meta property="og:title" content="<?php echo $title; ?>" />
```

### ⚪ XSS — `fv_simpler_seo.class.php:3679` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/fv_simpler_seo.class.php
+++ b/fv_simpler_seo.class.php
@@ -3679 +3679 @@
+  // FIX: esc_html( $description )   /* or esc_attr / wp_kses_post depending on context */
   <meta property="og:description" content="<?php echo $description; ?>" />
```

### ⚪ XSS — `fv_simpler_seo.class.php:3691` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/fv_simpler_seo.class.php
+++ b/fv_simpler_seo.class.php
@@ -3691 +3691 @@
+  // FIX: esc_html( $title )   /* or esc_attr / wp_kses_post depending on context */
   <meta name="twitter:title" content="<?php echo $title; ?>" />
```

### ⚪ XSS — `fv_simpler_seo.class.php:3693` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/fv_simpler_seo.class.php
+++ b/fv_simpler_seo.class.php
@@ -3693 +3693 @@
+  // FIX: esc_html( $description )   /* or esc_attr / wp_kses_post depending on context */
   <meta name="twitter:description" content="<?php echo $description; ?>" />
```

---

```
======================================
Round Summary

Target:          fv-all-in-one-seo-pack
Version:         1.9.7
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      echo get_post_meta($post_id, '_fv_event_date', true);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
