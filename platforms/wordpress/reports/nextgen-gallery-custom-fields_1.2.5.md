# Vulnerability Scan Report — `nextgen-gallery-custom-fields` v1.2.5

- Generated: 2026-08-13 02:00:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6672a8b35f612e1371f6116522f5c3e6176493cf4857da8289dffecb79802131`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 14 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🔶 axis_review | 4 |
| 🟢 likely_true_positive_dataflow | 8 |
| ⚪ needs_review | 5 |
| ⚫ likely_false_positive | 12 |

## Findings (candidates / confirmed)

### 🟠 SQLI — `ngg-custom-fields.php:289` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [interprocedural (param $gid)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -289 +289 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $fields )   /* never interpolate raw */
 			$fields = $wpdb->get_results($qry);
```

### 🟠 XSS — `ngg-custom-fields.php:362` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -362 +362 @@
+						// FIX: esc_html( $filepath )   /* or esc_attr / wp_kses_post depending on context */
 						<li><a href="<?php echo $filepath."&mode=images"; ?>">Image Custom Fields</a> <em>(Add custom fields to be added to images inside NextGEN Galleries)</em></li>
```

### 🟠 XSS — `ngg-custom-fields.php:363` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -363 +363 @@
+						// FIX: esc_html( $filepath )   /* or esc_attr / wp_kses_post depending on context */
 						<li><a href="<?php echo $filepath."&mode=gallery"; ?>">Gallery Custom Fields</a> <em>(Add custom fields to be added to NextGEN Galleries)</em></li>
```

### 🟠 XSS — `ngg-custom-fields.php:452` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -452 +452 @@
+								// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 								<form id="edit_field_form_<?php echo $val->id ?>" method="POST" action="<?php echo $filepath; ?>" accept-charset="utf-8" style="display:<?php echo $fstyle; ?>;">
```

### 🟠 XSS — `ngg-custom-fields.php:469` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -469 +469 @@
+								// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 								[ <a id="nggcf_edit_field_name_<?php echo $val->id; ?>" class="nggcf_edit_field_name" href="<?php echo $filepath; ?>&editname=<?php echo $val->id; ?>">Edit Name</a> ]
```

### 🟠 XSS — `ngg-custom-fields.php:470` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -470 +470 @@
+								// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 								[ <a id="nggcf_edit_field_link_<?php echo $val->id; ?>" class="nggcf_edit_field_link" href="<?php echo $filepath; ?>&editlink=<?php echo $val->id; ?>">Edit Linked Galleries</a> ]
```

### 🟠 XSS — `ngg-custom-fields.php:471` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -471 +471 @@
+								// FIX: esc_html( $filepath )   /* or esc_attr / wp_kses_post depending on context */
 								[ <a class="nggcf_del_field" href="<?php echo $filepath; ?>&delete=<?php echo $val->id; ?>">Delete Field</a> ]
```

### 🟠 XSS — `ngg-custom-fields.php:473` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -473 +473 @@
+									// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 									[ <a id="nggcf_edit_field_<?php echo $val->id; ?>" class="nggcf_edit_field" href="<?php echo $filepath; ?>&edit=<?php echo $val->id; ?>">Edit Options</a> ]
```

### 🟠 XSS — `ngg-custom-fields.php:476` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -476 +476 @@
+								// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 								<div id="nggcf-edit-link-<?php echo $val->id; ?>" class="nggcf-edit-link" style="display:<?php echo($_GET["editlink"] == $val->id ? "block" : "none"); ?>;">
```

### 🟠 XSS — `ngg-custom-fields.php:477` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -477 +477 @@
+									// FIX: esc_html( $filepath )   /* or esc_attr / wp_kses_post depending on context */
 									<form id="" method="POST" action="<?php echo $filepath; ?>" accept-charset="utf-8" >
```

### 🟠 XSS — `ngg-custom-fields.php:501` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -501 +501 @@
+									// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 									<div id="nggcf-edit-options-<?php echo $val->id; ?>" class="nggcf-edit-options" style="display:<?php echo($_GET["edit"] == $val->id ? "block" : "none"); ?>;">
```

### 🟠 XSS — `ngg-custom-fields.php:502` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -502 +502 @@
+										// FIX: esc_html( $filepath )   /* or esc_attr / wp_kses_post depending on context */
 										<form id="" method="POST" action="<?php echo $filepath; ?>" accept-charset="utf-8" >
```

### 🟠 XSS — `ngg-custom-fields.php:523` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -523 +523 @@
+				// FIX: esc_html( $filepath )   /* or esc_attr / wp_kses_post depending on context */
 				<form id="" method="POST" action="<?php echo $filepath; ?>" accept-charset="utf-8" >
```

### 🟠 SQLI — `ngg-custom-fields.php:728` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->get_row with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -728 +728 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $value )   /* never interpolate raw */
 			$value = $wpdb->get_row("SELECT * FROM ".$wpdb->prefix."nggcf_field_values WHERE fid = '".$custCol->id."' AND pid = '$pid'");
```

### 🟡 XSS — `ngg-custom-fields.php:397` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -397 +397 @@
+// FIX: esc_html( $err )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $err; ?>
```

### 🟡 XSS — `ngg-custom-fields.php:408` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -408 +408 @@
+// FIX: esc_html( $err )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $err; ?>
```

### 🟡 SQLI — `ngg-custom-fields.php:667` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -667 +667 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($qry);
```

### 🟢 SQLI — `ngg-custom-fields.php:184` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $config)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -184 +184 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 if($wpdb->query($qry) !== false) {
```

### 🟢 SQLI — `ngg-custom-fields.php:191` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $config)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -191 +191 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 if($wpdb->query($qry) !== false) {
```

### 🟢 SQLI — `ngg-custom-fields.php:230` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $config)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -230 +230 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($qry);
```

### 🟢 SQLI — `ngg-custom-fields.php:235` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $config)]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -235 +235 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 if($wpdb->get_row("SELECT * FROM ".$wpdb->prefix."nggcf_fields WHERE field_name = '".$wpdb->escape($config["field_name"])."' AND ngg_type = '".$wpdb->escape($config["ngg_type"])."'")) {
```

### 🟢 SQLI — `ngg-custom-fields.php:242` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $config)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -242 +242 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 if($wpdb->query($qry)) {
```

### 🟢 SQLI — `ngg-custom-fields.php:247` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $config)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -247 +247 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 if(!$wpdb->query($qry)) {
```

### 🟢 SQLI — `ngg-custom-fields.php:269` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $fid)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -269 +269 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 if($wpdb->query("DELETE FROM ".$wpdb->prefix."nggcf_field_values WHERE fid = ".$fid) !== false) {
```

### 🟢 SQLI — `ngg-custom-fields.php:297` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $fid)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -297 +297 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 return $wpdb->get_results("SELECT gal.*, link.id AS link_id, link.field_id AS nggcf_field_id FROM ".$wpdb->prefix."nggcf_fields_link AS link LEFT JOIN ".$wpdb->prefix."ngg_gallery AS gal ON link.gid = gal.gid WHERE link.field_id = '".$wpdb->escape($fid)."'");
```

### ⚪ XSS — `ngg-custom-fields.php:31` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -31 +31 @@
+// FIX: esc_html( $_SERVER["PHP_SELF"] )   /* or esc_attr / wp_kses_post depending on context */
 if(preg_match("#".basename(__FILE__)."#", $_SERVER["PHP_SELF"])) {die("You are not allowed to call this page directly.");}
```

### ⚪ SQLI — `ngg-custom-fields.php:208` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -208 +208 @@
+								// FIX: $wpdb->prepare( "... WHERE col = %s", $fields )   /* never interpolate raw */
 								if($fields = $wpdb->get_results("SELECT * FROM ".$wpdb->prefix."ngg_pictures WHERE galleryid = ".$val->gid)) {
```

### ⚪ SQLI — `ngg-custom-fields.php:308` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -308 +308 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $value )   /* never interpolate raw */
 				$value = $wpdb->get_results("SELECT vals.*, cols.field_name, cols.id AS field_id, cols.field_type FROM ".$wpdb->prefix."nggcf_field_values AS vals LEFT JOIN ".$wpdb->prefix."nggcf_fields AS cols ON vals.fid = cols.id WHERE vals.pid = '".$wpdb->escape($pid)."' AND cols.ngg_type = '".NGGCF_IMAGES."'");
```

### ⚪ SQLI — `ngg-custom-fields.php:320` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -320 +320 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $value )   /* never interpolate raw */
 				$value = $wpdb->get_results("SELECT vals.*, cols.field_name, cols.id AS field_id, cols.field_type FROM ".$wpdb->prefix."nggcf_field_values AS vals LEFT JOIN ".$wpdb->prefix."nggcf_fields AS cols ON vals.fid = cols.id WHERE cols.ngg_type = '".NGGCF_GALLERY."' AND vals.pid = '".$wpdb->escape($gid)."'");
```

### ⚪ SQLI — `ngg-custom-fields.php:839` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -839 +839 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $value )   /* never interpolate raw */
 				$value = $wpdb->get_row("SELECT * FROM ".$wpdb->prefix."nggcf_field_values WHERE pid = '".$wpdb->escape($gallery->gid)."' AND fid = '".$val->id."' AND ngg_type = '".NGGCF_GALLERY."'");
```

### 🔶 SQL_INJECTION — `ngg-custom-fields.php:269` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $fid reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `ngg-custom-fields.php:270` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $fid reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `ngg-custom-fields.php:289` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $fields reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `ngg-custom-fields.php:728` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $value reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `ngg-custom-fields.php:766` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -766 +766 @@
+									// FIX: esc_html( $_GET["gid"] )   /* or esc_attr / wp_kses_post depending on context */
 									cell.innerHTML = "Custom Columns<hr /><input type='hidden' name='nggcf_gallery[ngg_gallery_id]' value='<?php echo $_GET["gid"]; ?>' />";
```

### ⚫ SQLI — `ngg-custom-fields.php:779` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->get_row with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -779 +779 @@
+										// FIX: $wpdb->prepare( "... WHERE col = %s", $value )   /* never interpolate raw */
 										$value = $wpdb->get_row("SELECT * FROM ".$wpdb->prefix."nggcf_field_values WHERE pid = '".$wpdb->escape($_GET["gid"])."' AND fid = '".$val->id."' AND ngg_type = '".NGGCF_GALLERY."'");
```

### ⚫ XSS — `ngg-custom-fields.php:783` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -783 +783 @@
+											// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 											cell.innerHTML = '<input name="nggcf_gallery[<?php echo $val->id; ?>]" style="width:95%;" value="<?php echo $value->field_value; ?>" />';
```

### ⚫ XSS — `ngg-custom-fields.php:786` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -786 +786 @@
+											// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 											cell.innerHTML = '<textarea name="nggcf_gallery[<?php echo $val->id; ?>]" style="width:95%;"><?php echo str_replace(array("\r","\n"), array("\\r", "\\n"), $value->field_value); ?></textarea>';
```

### ⚫ XSS — `ngg-custom-fields.php:797` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -797 +797 @@
+												// FIX: esc_html( $optVal )   /* or esc_attr / wp_kses_post depending on context */
 												str += '<option value="<?php echo trim($optVal); ?>"<?php if(trim($optVal) == $value->field_value) {echo " selected";} ?>><?php echo trim($optVal); ?></option>';
```

### ⚫ XSS — `ngg-custom-fields.php:732` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -732 +732 @@
+				// FIX: esc_html( $pid )   /* or esc_attr / wp_kses_post depending on context */
 				<input name="nggcf_fields[<?php echo $pid ?>][<?php echo $custCol->id ?>]" style="width:95%;" value="<?php echo esc_attr($value->field_value); ?>" />
```

### ⚫ XSS — `ngg-custom-fields.php:735` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -735 +735 @@
+				// FIX: esc_html( $pid )   /* or esc_attr / wp_kses_post depending on context */
 				<textarea name="nggcf_fields[<?php echo $pid ?>][<?php echo $custCol->id ?>]" style="width:95%;"><?php echo esc_attr($value->field_value); ?></textarea>
```

### ⚫ XSS — `ngg-custom-fields.php:745` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -745 +745 @@
+						// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="<?php echo trim(esc_attr($val)); ?>"<?php echo trim(esc_attr($val)) == esc_attr($value->field_value) ? " selected" : "" ?>><?php echo trim(esc_attr($val)); ?></option>
```

### ⚫ XSS — `ngg-custom-fields.php:842` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -842 +842 @@
+					// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<input name="nggcf_gallery['.$val->id.']" style="width:95%;" value="'.esc_attr($value->field_value).'" />';
```

### ⚫ XSS — `ngg-custom-fields.php:845` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -845 +845 @@
+					// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<textarea name="nggcf_gallery['.$val->id.']" style="width:95%;">'.esc_attr($value->field_value).'</textarea>';
```

### ⚫ XSS — `ngg-custom-fields.php:852` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ngg-custom-fields.php
+++ b/ngg-custom-fields.php
@@ -852 +852 @@
+						// FIX: esc_html( $optVal )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<option value="'.trim(esc_attr($optVal)).'" '.(trim(esc_attr($optVal)) == esc_attr($value->field_value) ? ' selected="selected"' : '').'>'.trim(esc_attr($optVal)).'</option>';
```

### ⚫ SQL_INJECTION — `ngg-custom-fields.php:779` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis sqli: $value reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          nextgen-gallery-custom-fields
Version:         1.2.5
Finding:         sqli via wpdb->get_results
Status:          likely_true_positive
Candidates:      34  FalsePositives(x-verified): 12
Root Cause:      $fields = $wpdb->get_results($qry);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
