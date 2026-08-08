# Vulnerability Scan Report — `opt-out-for-google-analytics` v2.4

- Generated: 2026-08-08 05:11:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f8c9f791265652c48ebe954ee51ba4958be7a1e42dae2eaa9a98497431789bb1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 6 |
| ⚪ needs_review | 10 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 RCE — `2.4/inc/admin.class.php:367` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches extract with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/2.4/inc/admin.class.php
+++ b/2.4/inc/admin.class.php
@@ -367 +367 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $form_data ) + allowlist
         extract($form_data);
```

### 🟠 RCE — `inc/admin.class.php:367` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches extract with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/inc/admin.class.php
+++ b/inc/admin.class.php
@@ -367 +367 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $form_data ) + allowlist
         extract($form_data);
```

### ⚪ HEADER_INJECTION — `2.4/lib/csstidy/css_optimiser.php:113` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/2.4/lib/csstidy/css_optimiser.php
+++ b/2.4/lib/csstidy/css_optimiser.php
@@ -113 +113 @@
+	// FIX: strip CR/LF and sanitize before header( $_REQUEST['custom'] )
 	setcookie ('custom_template', $_REQUEST['custom'], time()+360000);
```

### ⚪ XSS — `2.4/lib/csstidy/css_optimiser.php:246` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/2.4/lib/csstidy/css_optimiser.php
+++ b/2.4/lib/csstidy/css_optimiser.php
@@ -246 +246 @@
+				 // FIX: esc_html( $is_custom )   /* or esc_attr / wp_kses_post depending on context */
 				 if ($is_custom) echo
```

### ⚪ XSS — `2.4/lib/csstidy/css_optimiser.php:249` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/2.4/lib/csstidy/css_optimiser.php
+++ b/2.4/lib/csstidy/css_optimiser.php
@@ -249 +249 @@
+				// FIX: esc_html( $_COOKIE['custom_template'] )   /* or esc_attr / wp_kses_post depending on context */
 				!empty($_COOKIE['custom_template'])) echo
```

### ⚪ XSS — `2.4/lib/csstidy/css_optimiser.php:333` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/2.4/lib/csstidy/css_optimiser.php
+++ b/2.4/lib/csstidy/css_optimiser.php
@@ -333 +333 @@
+					 // FIX: esc_html( $_REQUEST['whole_file'] )   /* or esc_attr / wp_kses_post depending on context */
 					 <?php if (isset($_REQUEST['whole_file'])) echo 'checked="checked"'; ?> />
```

### ⚪ XSS — `2.4/lib/csstidy/css_optimiser.php:338` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/2.4/lib/csstidy/css_optimiser.php
+++ b/2.4/lib/csstidy/css_optimiser.php
@@ -338 +338 @@
+					 // FIX: esc_html( $_REQUEST['file_output'] )   /* or esc_attr / wp_kses_post depending on context */
 					 <?php if (isset($_REQUEST['file_output'])) echo 'checked="checked"'; ?> />
```

### ⚪ HEADER_INJECTION — `lib/csstidy/css_optimiser.php:113` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/csstidy/css_optimiser.php
+++ b/lib/csstidy/css_optimiser.php
@@ -113 +113 @@
+	// FIX: strip CR/LF and sanitize before header( $_REQUEST['custom'] )
 	setcookie ('custom_template', $_REQUEST['custom'], time()+360000);
```

### ⚪ XSS — `lib/csstidy/css_optimiser.php:246` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/csstidy/css_optimiser.php
+++ b/lib/csstidy/css_optimiser.php
@@ -246 +246 @@
+				 // FIX: esc_html( $is_custom )   /* or esc_attr / wp_kses_post depending on context */
 				 if ($is_custom) echo
```

### ⚪ XSS — `lib/csstidy/css_optimiser.php:249` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/csstidy/css_optimiser.php
+++ b/lib/csstidy/css_optimiser.php
@@ -249 +249 @@
+				// FIX: esc_html( $_COOKIE['custom_template'] )   /* or esc_attr / wp_kses_post depending on context */
 				!empty($_COOKIE['custom_template'])) echo
```

### ⚪ XSS — `lib/csstidy/css_optimiser.php:333` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/csstidy/css_optimiser.php
+++ b/lib/csstidy/css_optimiser.php
@@ -333 +333 @@
+					 // FIX: esc_html( $_REQUEST['whole_file'] )   /* or esc_attr / wp_kses_post depending on context */
 					 <?php if (isset($_REQUEST['whole_file'])) echo 'checked="checked"'; ?> />
```

### ⚪ XSS — `lib/csstidy/css_optimiser.php:338` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/csstidy/css_optimiser.php
+++ b/lib/csstidy/css_optimiser.php
@@ -338 +338 @@
+					 // FIX: esc_html( $_REQUEST['file_output'] )   /* or esc_attr / wp_kses_post depending on context */
 					 <?php if (isset($_REQUEST['file_output'])) echo 'checked="checked"'; ?> />
```

### 🔶 FILE_UPLOAD — `2.4/lib/csstidy/css_optimiser.php:1` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in @file:2.4\lib\csstidy\css_optimiser.php (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `lib/csstidy/css_optimiser.php:1` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in @file:lib\csstidy\css_optimiser.php (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `2.4/inc/admin.class.php:509` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/admin.class.php:509` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `2.4/inc/utils.class.php:579` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/utils.class.php:579` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `2.4/lib/csstidy/css_optimiser.php:226` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/2.4/lib/csstidy/css_optimiser.php
+++ b/2.4/lib/csstidy/css_optimiser.php
@@ -226 +226 @@
+			// FIX: esc_html( $lang[$l] )   /* or esc_attr / wp_kses_post depending on context */
 			class="block"><?php echo $lang[$l][9]; ?></label><textarea id="css_text" name="css_text" rows="20" cols="35"><?php if (isset($_REQUEST['css_text'])) echo htmlspecialchars($_REQUEST['css_text'], ENT_QUOTES, "utf-8"); ?></textarea>
```

### ⚫ XSS — `2.4/lib/csstidy/css_optimiser.php:229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/2.4/lib/csstidy/css_optimiser.php
+++ b/2.4/lib/csstidy/css_optimiser.php
@@ -229 +229 @@
+			// FIX: esc_html( $_REQUEST['url'] )   /* or esc_attr / wp_kses_post depending on context */
 			!empty($_REQUEST['url'])) echo 'value="',htmlspecialchars($_REQUEST['url'], ENT_QUOTES, 'utf-8'),'"'; ?>
```

### ⚫ XSS — `lib/csstidy/css_optimiser.php:226` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/csstidy/css_optimiser.php
+++ b/lib/csstidy/css_optimiser.php
@@ -226 +226 @@
+			// FIX: esc_html( $lang[$l] )   /* or esc_attr / wp_kses_post depending on context */
 			class="block"><?php echo $lang[$l][9]; ?></label><textarea id="css_text" name="css_text" rows="20" cols="35"><?php if (isset($_REQUEST['css_text'])) echo htmlspecialchars($_REQUEST['css_text'], ENT_QUOTES, "utf-8"); ?></textarea>
```

### ⚫ XSS — `lib/csstidy/css_optimiser.php:229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/csstidy/css_optimiser.php
+++ b/lib/csstidy/css_optimiser.php
@@ -229 +229 @@
+			// FIX: esc_html( $_REQUEST['url'] )   /* or esc_attr / wp_kses_post depending on context */
 			!empty($_REQUEST['url'])) echo 'value="',htmlspecialchars($_REQUEST['url'], ENT_QUOTES, 'utf-8'),'"'; ?>
```

---

```
======================================
Round Summary

Target:          opt-out-for-google-analytics
Version:         2.4
Finding:         rce via extract
Status:          likely_true_positive
Candidates:      18  FalsePositives(x-verified): 4
Root Cause:      extract($form_data);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
