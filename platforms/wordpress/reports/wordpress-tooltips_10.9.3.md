# Vulnerability Scan Report — `wordpress-tooltips` v10.9.3

- Generated: 2026-08-06 00:26:01Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `604dd79ead9e1f0c58430c93f8a136321ae7c7f5e6b8fcd99170db4f2659decf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🔵 inconclusive_authgated | 20 |
| ⚫ likely_false_positive | 16 |

## Findings (candidates / confirmed)

### 🔵 LFI — `rules/ttsimport.php:96` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches fopen, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/rules/ttsimport.php
+++ b/rules/ttsimport.php
@@ -96 +96 @@
+        // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
         $handle = fopen($file['tmp_name'], "r");
```

### 🔵 OPTIONS_WRITE — `tooltipsfunctions.php:16` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -16 +16 @@
+		    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		    update_option("onlyFirstKeyword", sanitize_text_field($_POST['onlyFirstKeyword']));
```

### 🔵 OPTIONS_WRITE — `tooltipsfunctions.php:31` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -31 +31 @@
+		    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		    update_option("enableTooltipsForImage",sanitize_text_field($_POST['enableTooltipsForImage']));
```

### 🔵 OPTIONS_WRITE — `tooltipsfunctions.php:46` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -46 +46 @@
+		    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		    update_option("enableTooltipsForExcerpt",sanitize_text_field($_POST['enableTooltipsForExcerpt']));
```

### 🔵 OPTIONS_WRITE — `tooltipsfunctions.php:62` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -62 +62 @@
+		    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		    update_option("disableInHomePage", sanitize_text_field($_POST['disableInHomePage']));
```

### 🔵 OPTIONS_WRITE — `tooltipsfunctions.php:78` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -78 +78 @@
+		    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		    update_option("showOnlyInSingleCategory",sanitize_text_field($_POST['cat']));
```

### 🔵 OPTIONS_WRITE — `tooltipsfunctions.php:93` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -93 +93 @@
+		    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		    update_option("toolstipsAnimationClass", sanitize_text_field($_POST['toolstipsAnimationClass']));
```

### 🔵 OPTIONS_WRITE — `tooltipsfunctions.php:107` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -107 +107 @@
+		    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		    update_option("enableTooltipsForTags",sanitize_text_field($_POST['enableTooltipsForTag']));
```

### 🔵 OPTIONS_WRITE — `tooltipsfunctions.php:134` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -134 +134 @@
+		    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		    update_option("selectedTooltipStyle",sanitize_text_field($_POST['selectedTooltipStyle']));
```

### 🔵 OPTIONS_WRITE — `tooltipsfunctions.php:156` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -156 +156 @@
+		    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		    update_option("showToolstipsCloseButtonSelect",sanitize_text_field($_POST['showToolstipsCloseButtonSelect']));
```

### 🔵 OPTIONS_WRITE — `tooltipsfunctions.php:173` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -173 +173 @@
+		    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		    update_option("tooltipZindexValue",sanitize_text_field($_POST['tooltipZindexValue']));
```

### 🔵 OPTIONS_WRITE — `tooltipsfunctions.php:192` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -192 +192 @@
+		    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		    update_option("tooltipHookPriorityValue",sanitize_text_field($_POST['tooltipHookPriorityValue']));
```

### 🔵 OPTIONS_WRITE — `tooltipsfunctions.php:209` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -209 +209 @@
+		    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		    update_option("disabletooltipinhtmltag",sanitize_text_field($_POST['disabletooltipinhtmltag']));
```

### 🔵 OPTIONS_WRITE — `tooltipsfunctions.php:224` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -224 +224 @@
+		    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		    update_option("enabletooltipsPopupCreditLinkInPopupWindow",sanitize_text_field($_POST['enabletooltipsPopupCreditLinkInPopupWindow']));
```

### 🔵 OPTIONS_WRITE — `tooltipsfunctions.php:238` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -238 +238 @@
+		    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		    update_option("disabletooltipentiresite",sanitize_text_field($_POST['selectdisabletooltipentiresite']));
```

### 🔵 OPTIONS_WRITE — `tooltipsfunctions.php:253` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -253 +253 @@
+		    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		    update_option("disabletooltipmobile",sanitize_text_field($_POST['selectdisabletooltipmobile']));
```

### 🔵 OPTIONS_WRITE — `tooltipsfunctions.php:269` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -269 +269 @@
+		    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		    update_option("enableMoveInlineJsToFooter",sanitize_text_field($_POST['enableMoveInlineJsToFooter']));
```

### 🔵 OPTIONS_WRITE — `tooltipsfunctions.php:284` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -284 +284 @@
+		    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		    update_option("enableTooltipsForCategoryTitle",sanitize_text_field($_POST['enableTooltipsForCategoryTitle']));
```

### 🔵 OPTIONS_WRITE — `tooltipsfunctions.php:326` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -326 +326 @@
+			    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			    update_option("disabletooltipforclassandids",sanitize_text_field($_POST['disabletooltipforclassandids']));
```

### 🔵 OPTIONS_WRITE — `tooltipsfunctions.php:365` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -365 +365 @@
+	        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	        update_option("seletEnableJqueryMigrate", sanitize_text_field($_POST['seletEnableJqueryMigrate']));
```

### 🔶 XSS — `tooltips.php:2576` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=hidezeronumberitem)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `tooltipsfunctions.php:2637` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -2637 +2637 @@
+// FIX: esc_html( $m_title )   /* or esc_attr / wp_kses_post depending on context */
 echo $m_title;
```

### ⚫ OPTIONS_WRITE — `tooltipsfunctions.php:121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -121 +121 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option("showImageinglossary",$_POST['showImageinglossary']);
```

### ⚫ OPTIONS_WRITE — `tooltipsfunctions.php:2642` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/tooltipsfunctions.php
+++ b/tooltipsfunctions.php
@@ -2642 +2642 @@
+    	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     	update_option('titleTooltipsControl',sanitize_text_field($_POST['HiddenTooltipsControl'])); //7.6.7
```

### ⚫ XSS — `directory/member-directory.php:178` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=glossarySelectedNavItemFontSize)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `tooltips.php:679` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=tooltipZindexValue)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `tooltips.php:766` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=siteurl)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `tooltips.php:789` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=selectedTooltipStyle)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `tooltips.php:833` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=siteurl)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `tooltips.php:872` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=selectedTooltipStyle)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `tooltips.php:2568` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=enableLanguageForGlossary)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `tooltips.php:2570` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=hidezeronumberitem)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `tooltips.php:2600` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=glossaryNumbersOrNot)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `tooltips.php:2614` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=glossaryLanguageCustomNavALL)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `tooltips.php:2623` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=glossaryNavItemFontSize)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `tooltips.php:2973` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=toolstipsFontSize)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `tooltips.php:2989` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=glossaryIndexPageTermFontSize)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wordpress-tooltips
Version:         10.9.3
Finding:         lfi via fopen
Status:          inconclusive_authgated
Candidates:      21  FalsePositives(x-verified): 16
Root Cause:      $handle = fopen($file['tmp_name'], "r");
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
