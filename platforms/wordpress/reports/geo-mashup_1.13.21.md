# Vulnerability Scan Report — `geo-mashup` v1.13.21

- Generated: 2026-09-02 04:07:41Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `02d6e65f68f552e5d8667258cd5ba27f003e4bb38e96f8ef928a051f239e6ae9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 8 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 XSS — `geo-mashup-db.php:2263` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/geo-mashup-db.php
+++ b/geo-mashup-db.php
@@ -2263 +2263 @@
+// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 echo "$key\n";
```

### 🟡 XSS — `geo-query.php:275` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/geo-query.php
+++ b/geo-query.php
@@ -275 +275 @@
+// FIX: esc_html( $json )   /* or esc_attr / wp_kses_post depending on context */
 echo $json;
```

### 🟢 SQLI — `geo-mashup-db.php:1438` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $object_id/$object_name)]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/geo-mashup-db.php
+++ b/geo-mashup-db.php
@@ -1438 +1438 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $object_location )   /* never interpolate raw */
 $object_location = $wpdb->get_row( $select_string );
```

### ⚪ XSS — `default-templates/search-form.php:52` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/default-templates/search-form.php
+++ b/default-templates/search-form.php
@@ -52 +52 @@
+							// FIX: esc_html( $widget )   /* or esc_attr / wp_kses_post depending on context */
 							if ( $widget->get_default_value( $_POST, 'map_terms' ) == $term->term_id ) echo ' selected="selected"';	?>>
```

### 🔶 PHP_OBJECT_INJECTION — `geo-mashup-db.php:642` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=geo_mashup_activation_log, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `default-templates/search-form.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/default-templates/search-form.php
+++ b/default-templates/search-form.php
@@ -26 +26 @@
+			// FIX: esc_html( $_POST['location_text'] )   /* or esc_attr / wp_kses_post depending on context */
 			placeholder="<?php if ( !empty( $_POST['location_text'] ) ) { echo esc_attr( $_POST['location_text'] ); } else if ( !empty( $instance['default_search_text'] ) ) {echo esc_attr( $instance['default_search_text'] );} ?>"
```

---

```
======================================
Round Summary

Target:          geo-mashup
Version:         1.13.21
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      echo "$key\n";
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
