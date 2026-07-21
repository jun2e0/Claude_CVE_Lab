# Vulnerability Scan Report — `affiliates-manager` v2.9.53

- Generated: 2026-07-21 15:35:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4aad57c2603d44b45b3bfc0b77776dec503f143aa8abdee5b8a3c3426e8f3396`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟡 likely_true_positive_semgrep | 4 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `classes/ClickTracking.php:40` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/classes/ClickTracking.php
+++ b/classes/ClickTracking.php
@@ -40 +40 @@
+                // FIX: strip CR/LF and sanitize before header( $aff_id )
                 setcookie('wpam_id', $aff_id, $cookie_life_time, "/", COOKIE_DOMAIN);
```

### 🟠 HEADER_INJECTION — `classes/ClickTracking.php:48` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/classes/ClickTracking.php
+++ b/classes/ClickTracking.php
@@ -48 +48 @@
+            // FIX: strip CR/LF and sanitize before header( $aff_id )
             setcookie('wpam_id', $aff_id, $cookie_life_time, "/", COOKIE_DOMAIN);
```

### 🟠 XSS — `source/Pages/Admin/AdminPage.php:40` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/source/Pages/Admin/AdminPage.php
+++ b/source/Pages/Admin/AdminPage.php
@@ -40 +40 @@
+		// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 		echo $response->render();
```

### 🟠 RCE — `source/Tracking/RequestTracker.php:61` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `system`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches system with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches system

**Suggested fix (diff):**

```diff
--- a/source/Tracking/RequestTracker.php
+++ b/source/Tracking/RequestTracker.php
@@ -61 +61 @@
+                // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $strRefKey ) + allowlist
                 if(is_numeric($strRefKey)){  //$strRefKey contains affiliate ID from the new cookie system (wpam_id)
```

### 🟡 SQLI — `classes/ListAffiliatesTable.php:118` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/ListAffiliatesTable.php
+++ b/classes/ListAffiliatesTable.php
@@ -118 +118 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $selectdb )   /* never interpolate raw */
 $selectdb = $wpdb->get_row("SELECT * FROM $record_table_name WHERE affiliateId='$row'");
```

### 🟡 SQLI — `classes/ListAffiliatesTable.php:127` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/ListAffiliatesTable.php
+++ b/classes/ListAffiliatesTable.php
@@ -127 +127 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->query($updatedb);
```

### 🟡 SQLI — `classes/ListClicksTable.php:104` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/ListClicksTable.php
+++ b/classes/ListClicksTable.php
@@ -104 +104 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->query($updatedb);
```

### 🟡 SQLI — `classes/ListCommissionTable.php:115` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/ListCommissionTable.php
+++ b/classes/ListCommissionTable.php
@@ -115 +115 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->query($updatedb);
```

### 🟢 RCE — `classes/CommissionTracking.php:27` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `system`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $args)]: taint reaches system

**Suggested fix (diff):**

```diff
--- a/classes/CommissionTracking.php
+++ b/classes/CommissionTracking.php
@@ -27 +27 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $aff_id ) + allowlist
 if(isset($aff_id) && is_numeric($aff_id)){  //aff_id contains affiliate ID from the new cookie system (wpam_id)
```

### 🟢 PATH_TRAVERSAL — `source/Util/DebugLogger.php:89` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $content)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/source/Util/DebugLogger.php
+++ b/source/Util/DebugLogger.php
@@ -89 +89 @@
+// FIX: sanitize_file_name( basename( $fp ) ) + base-dir containment check
 fwrite($fp, $content);
```

### 🟢 XSS — `source/Util/DebugLogger.php:128` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $array_to_write)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/source/Util/DebugLogger.php
+++ b/source/Util/DebugLogger.php
@@ -128 +128 @@
+// FIX: esc_html( $array_to_write )   /* or esc_attr / wp_kses_post depending on context */
 print_r($array_to_write);
```

### ⚪ RCE — `source/Tracking/RequestTracker.php:105` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `system`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/source/Tracking/RequestTracker.php
+++ b/source/Tracking/RequestTracker.php
@@ -105 +105 @@
+                // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $strRefKey ) + allowlist
                 if(is_numeric($strRefKey)){  //$strRefKey contains affiliate ID from the new cookie system (wpam_id)
```

## Cross-verified false positives

### ⚫ SQLI — `classes/ClickTracking.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/ClickTracking.php
+++ b/classes/ClickTracking.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $affiliate )   /* never interpolate raw */
                 $affiliate = $wpdb->get_row($wpdb->prepare($query, $strRefKey));
```

### ⚫ SQLI — `classes/ClickTracking.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/ClickTracking.php
+++ b/classes/ClickTracking.php
@@ -19 +19 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $affiliate )   /* never interpolate raw */
                 $affiliate = $wpdb->get_row($wpdb->prepare($query, $strRefKey));
```

### ⚫ XSS — `classes/ListTable.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/ListTable.php
+++ b/classes/ListTable.php
@@ -89 +89 @@
+            // FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="orderby" value="' . esc_attr($_REQUEST['orderby']) . '" />';
```

### ⚫ XSS — `classes/ListTable.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/ListTable.php
+++ b/classes/ListTable.php
@@ -91 +91 @@
+            // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="order" value="' . esc_attr($_REQUEST['order']) . '" />';
```

### ⚫ XSS — `classes/ListTable.php:231` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/ListTable.php
+++ b/classes/ListTable.php
@@ -231 +231 @@
+                // FIX: esc_html( $mode )   /* or esc_attr / wp_kses_post depending on context */
                 echo "<a href='" . esc_url(add_query_arg('mode', $mode, $_SERVER['REQUEST_URI'])) . "' $class><img id='view-switch-$mode' src='" . esc_url(includes_url('images/blank.gif')) . "' width='20' height='20' title='$title' alt='$title' /></a>\n";
```

### ⚫ XSS — `html/admin/affiliates_list.php:118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/html/admin/affiliates_list.php
+++ b/html/admin/affiliates_list.php
@@ -118 +118 @@
+                        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page']); ?>" />
```

### ⚫ XSS — `source/Admin-menu/wpam-clicks-menu.php:57` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/source/Admin-menu/wpam-clicks-menu.php
+++ b/source/Admin-menu/wpam-clicks-menu.php
@@ -57 +57 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page']); ?>" />
```

### ⚫ XSS — `source/Admin-menu/wpam-commission-menu.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/source/Admin-menu/wpam-commission-menu.php
+++ b/source/Admin-menu/wpam-commission-menu.php
@@ -101 +101 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page']); ?>" />
```

### ⚫ SQLI — `source/Tracking/RequestTracker.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/source/Tracking/RequestTracker.php
+++ b/source/Tracking/RequestTracker.php
@@ -37 +37 @@
+                        // FIX: $wpdb->prepare( "... WHERE col = %s", $trackingToken )   /* never interpolate raw */
                         $trackingToken = $wpdb->get_row($wpdb->prepare($query, $strRefKey));
```

### ⚫ SQLI — `source/Tracking/RequestTracker.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/source/Tracking/RequestTracker.php
+++ b/source/Tracking/RequestTracker.php
@@ -81 +81 @@
+                        // FIX: $wpdb->prepare( "... WHERE col = %s", $trackingToken )   /* never interpolate raw */
                         $trackingToken = $wpdb->get_row($wpdb->prepare($query, $strRefKey));
```

---

```
======================================
Round Summary

Target:          affiliates-manager
Version:         2.9.53
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 10
Root Cause:      setcookie('wpam_id', $aff_id, $cookie_life_time, "/", COOKIE_DOMAIN);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
