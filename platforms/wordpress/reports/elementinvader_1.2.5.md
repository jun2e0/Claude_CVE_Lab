# Vulnerability Scan Report — `elementinvader` v1.2.5

- Generated: 2026-08-10 22:34:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fdedd171d716033c0e359d1d8bd46e98dcd7ad30e8740405997a32c06a9b94f0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🔶 axis_review | 2 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 XSS — `application/controllers/Elementinvader.php:462` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/application/controllers/Elementinvader.php
+++ b/application/controllers/Elementinvader.php
@@ -462 +462 @@
+        // FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
         echo $results;
```

### 🟠 XSS — `application/controllers/Elementinvader.php:468` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/application/controllers/Elementinvader.php
+++ b/application/controllers/Elementinvader.php
@@ -468 +468 @@
+        // FIX: esc_html( $_POST['icon'] )   /* or esc_attr / wp_kses_post depending on context */
         if(!isset($_POST['icon']))exit('parameter icon missing');
```

### 🟠 XSS — `application/controllers/Elementinvader.php:485` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/application/controllers/Elementinvader.php
+++ b/application/controllers/Elementinvader.php
@@ -485 +485 @@
+        // FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
         echo $results;
```

### 🔶 XSS — `application/views/elementinvader_marketplace/index.php:178` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=elementinvader_api_token)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-elementinvader-review-request.php:93` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_handler is [ANY-LOGGED-IN? | HIGH] with guard=elementinvader_review_action and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `application/controllers/Elementinvader.php:180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/controllers/Elementinvader.php
+++ b/application/controllers/Elementinvader.php
@@ -180 +180 @@
+        // FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode($results);
```

### ⚫ XSS — `application/controllers/Elementinvader.php:283` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/controllers/Elementinvader.php
+++ b/application/controllers/Elementinvader.php
@@ -283 +283 @@
+                    // FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
                     echo json_encode($results);
```

### ⚫ XSS — `application/controllers/Elementinvader.php:398` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/controllers/Elementinvader.php
+++ b/application/controllers/Elementinvader.php
@@ -398 +398 @@
+        // FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode($results);
```

### ⚫ XSS — `application/views/elementinvader_contact/index.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/elementinvader_contact/index.php
+++ b/application/views/elementinvader_contact/index.php
@@ -84 +84 @@
+                    // FIX: esc_html( $_GET['subject'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input name="subject" type="text" class="form-control" id="contactForm_subject" value="<?php if(isset($_GET['subject'])):?><?php echo esc_html($_GET['subject']);?><?php endif;?>" placeholder="Subject">
```

### ⚫ XSS — `application/views/elementinvader_contact/index.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/elementinvader_contact/index.php
+++ b/application/views/elementinvader_contact/index.php
@@ -88 +88 @@
+                    // FIX: esc_html( $_GET['page_title'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input required="required" name="template_related" type="text" class="form-control" id="contactForm_template_related" value="<?php if(isset($_GET['page_title'])):?><?php echo esc_html($_GET['page_title']);?><?php endif;?> <?php if(isset($_GET['template_id'])):?>#<?php echo esc_html($_GET['template_id']);?><?php endif;?>" placeholder="<?php echo __('Link, id, title','elementinvader'); ?>">
```

### ⚫ XSS — `application/views/elementinvader_contact/index.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/elementinvader_contact/index.php
+++ b/application/views/elementinvader_contact/index.php
@@ -104 +104 @@
+                    // FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
                     <textarea name="message" class="form-control" id="contactForm_message" rows="10"><?php if(isset($_GET['message'])):?><?php echo esc_html($_GET['message']);?><?php endif;?></textarea>
```

---

```
======================================
Round Summary

Target:          elementinvader
Version:         1.2.5
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 6
Root Cause:      echo $results;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
