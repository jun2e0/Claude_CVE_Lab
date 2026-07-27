# Vulnerability Scan Report — `joomsport-sports-league-results-management` v5.7.10

- Generated: 2026-07-27 09:36:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `63687008e510aa850c2de1eaa9b56276f540707e3a1900d34c0ccad42fd88162`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| 🟢 likely_true_positive_dataflow | 8 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/meta-boxes/joomsport-meta-team.php:542` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/meta-boxes/joomsport-meta-team.php
+++ b/includes/meta-boxes/joomsport-meta-team.php
@@ -542 +542 @@
+// FIX: json_decode($metadata2) OR unserialize($metadata2, ['allowed_classes' => false])
 $metadata2 = isset($groups[0]->group_partic)?  unserialize($groups[0]->group_partic):array();
```

### 🟡 SQLI — `includes/pages/joomsport-page-extrafields.php:42` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/pages/joomsport-page-extrafields.php
+++ b/includes/pages/joomsport-page-extrafields.php
@@ -42 +42 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_results( $sql, 'ARRAY_A' );
```

### 🟡 SQLI — `includes/pages/joomsport-page-stages.php:42` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/pages/joomsport-page-stages.php
+++ b/includes/pages/joomsport-page-stages.php
@@ -42 +42 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_results( $sql, 'ARRAY_A' );
```

### 🟡 DESERIALIZE — `includes/posts/joomsport-post-season.php:422` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/posts/joomsport-post-season.php
+++ b/includes/posts/joomsport-post-season.php
@@ -422 +422 @@
+// FIX: json_decode($metadata) OR unserialize($metadata, ['allowed_classes' => false])
 $metadata = isset($group->group_partic)?  unserialize($group->group_partic):array();
```

### 🟢 XSS — `includes/classes/sports/templates/JoomSportSportTennisTmpl.php:25` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/classes/sports/templates/JoomSportSportTennisTmpl.php
+++ b/includes/classes/sports/templates/JoomSportSportTennisTmpl.php
@@ -25 +25 @@
+// FIX: esc_html( $score[$intA] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="number" name="tHomescoreExp[]" class="jsScrHmVExp" value="<?php echo isset($score[$intA]["tHomescoreExp"])?$score[$intA]["tHomescoreExp"]:"";?>" />
```

### 🟢 XSS — `includes/classes/sports/templates/JoomSportSportTennisTmpl.php:29` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/classes/sports/templates/JoomSportSportTennisTmpl.php
+++ b/includes/classes/sports/templates/JoomSportSportTennisTmpl.php
@@ -29 +29 @@
+// FIX: esc_html( $score[$intA] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="number" name="tAwayscore[]" class="form-control" style="max-width:50px;" value="<?php echo isset($score[$intA]["tAwayscore"])?$score[$intA]["tAwayscore"]:"";?>" />
```

### 🟢 XSS — `includes/classes/sports/templates/JoomSportSportTennisTmpl.php:95` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/classes/sports/templates/JoomSportSportTennisTmpl.php
+++ b/includes/classes/sports/templates/JoomSportSportTennisTmpl.php
@@ -95 +95 @@
+// FIX: esc_html( $tclass )   /* or esc_attr / wp_kses_post depending on context */
 <div class="tennisSetDiv<?php echo $tclass;?>">
```

### 🟢 XSS — `includes/classes/sports/templates/JoomSportSportTennisTmpl.php:122` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/classes/sports/templates/JoomSportSportTennisTmpl.php
+++ b/includes/classes/sports/templates/JoomSportSportTennisTmpl.php
@@ -122 +122 @@
+// FIX: esc_html( $tclass )   /* or esc_attr / wp_kses_post depending on context */
 <div  class="tennisSetDiv<?php echo $tclass;?>">
```

### 🟢 XSS — `includes/classes/sports/templates/JoomSportSportTennisTmpl.php:184` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/classes/sports/templates/JoomSportSportTennisTmpl.php
+++ b/includes/classes/sports/templates/JoomSportSportTennisTmpl.php
@@ -184 +184 @@
+// FIX: esc_html( $tclass )   /* or esc_attr / wp_kses_post depending on context */
 <div class="tennisSetDiv<?php echo $tclass;?>">
```

### 🟢 XSS — `includes/classes/sports/templates/JoomSportSportTennisTmpl.php:203` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/classes/sports/templates/JoomSportSportTennisTmpl.php
+++ b/includes/classes/sports/templates/JoomSportSportTennisTmpl.php
@@ -203 +203 @@
+// FIX: esc_html( $tclass )   /* or esc_attr / wp_kses_post depending on context */
 <div class="tennisSetDiv<?php echo $tclass;?>">
```

### 🟢 XSS — `includes/meta-boxes/joomsport-meta-match.php:384` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/meta-boxes/joomsport-meta-match.php
+++ b/includes/meta-boxes/joomsport-meta-match.php
@@ -384 +384 @@
+// FIX: esc_html( $jersey[$home_team] )   /* or esc_attr / wp_kses_post depending on context */
 echo $jersey[$home_team];
```

### 🟢 XSS — `includes/meta-boxes/joomsport-meta-match.php:422` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/meta-boxes/joomsport-meta-match.php
+++ b/includes/meta-boxes/joomsport-meta-match.php
@@ -422 +422 @@
+// FIX: esc_html( $jersey[$away_team] )   /* or esc_attr / wp_kses_post depending on context */
 echo $jersey[$away_team];
```

## Cross-verified false positives

### ⚫ SQLI — `includes/pages/joomsport-page-boxfields.php:368` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pages/joomsport-page-boxfields.php
+++ b/includes/pages/joomsport-page-boxfields.php
@@ -368 +368 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $item )   /* never interpolate raw */
                 $item = $wpdb->get_row($wpdb->prepare("SELECT * FROM {$wpdb->joomsport_box} WHERE id = %d", intval($_REQUEST['id'])), ARRAY_A);
```

### ⚫ SQLI — `includes/pages/joomsport-page-events.php:368` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pages/joomsport-page-events.php
+++ b/includes/pages/joomsport-page-events.php
@@ -368 +368 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $item )   /* never interpolate raw */
                 $item = $wpdb->get_row($wpdb->prepare("SELECT * FROM {$wpdb->joomsport_events} WHERE id = %d", intval($_REQUEST['id'])), ARRAY_A);
```

### ⚫ SQLI — `includes/pages/joomsport-page-extrafields.php:360` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pages/joomsport-page-extrafields.php
+++ b/includes/pages/joomsport-page-extrafields.php
@@ -360 +360 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $item )   /* never interpolate raw */
                 $item = $wpdb->get_row($wpdb->prepare("SELECT * FROM {$wpdb->joomsport_ef} WHERE id = %d", intval($_REQUEST['id'])), ARRAY_A);
```

### ⚫ SQLI — `includes/pages/joomsport-page-extrafields.php:753` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pages/joomsport-page-extrafields.php
+++ b/includes/pages/joomsport-page-extrafields.php
@@ -753 +753 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                     $wpdb->query($wpdb->prepare('UPDATE '.$wpdb->joomsport_ef_select.' SET sel_value=%s, eordering=%d WHERE id=%d', $selname, $eordering, isset($_POST['adeslid'][$mj])?intval($_POST['adeslid'][$mj]):0));
```

### ⚫ SQLI — `includes/pages/joomsport-page-sports.php:152` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pages/joomsport-page-sports.php
+++ b/includes/pages/joomsport-page-sports.php
@@ -152 +152 @@
+                  // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                   $wpdb->query("UPDATE {$wpdb->termmeta} SET meta_value='1' WHERE meta_key='sport_id' AND meta_value=".absint( $_GET['sport']));
```

### ⚫ SQLI — `includes/pages/joomsport-page-sports.php:336` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pages/joomsport-page-sports.php
+++ b/includes/pages/joomsport-page-sports.php
@@ -336 +336 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $item )   /* never interpolate raw */
                 $item = $wpdb->get_row($wpdb->prepare("SELECT * FROM {$table_name} WHERE sportID = %d", array(intval($_REQUEST['id']))), ARRAY_A);
```

### ⚫ SQLI — `includes/pages/joomsport-page-stages.php:302` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pages/joomsport-page-stages.php
+++ b/includes/pages/joomsport-page-stages.php
@@ -302 +302 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $item )   /* never interpolate raw */
                 $item = $wpdb->get_row($wpdb->prepare("SELECT * FROM {$wpdb->joomsport_maps} WHERE id = %d", intval($_REQUEST['id'])), ARRAY_A);
```

---

```
======================================
Round Summary

Target:          joomsport-sports-league-results-management
Version:         5.7.10
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      12  FalsePositives(x-verified): 7
Root Cause:      $metadata2 = isset($groups[0]->group_partic)?  unserialize($groups[0]->group_par
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
