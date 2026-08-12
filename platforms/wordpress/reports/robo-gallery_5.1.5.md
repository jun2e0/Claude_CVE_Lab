# Vulnerability Scan Report — `robo-gallery` v5.1.5

- Generated: 2026-08-12 02:41:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f6881de69f82cf249f9218af822a763ebfedab9accfc07a3d2595c9926cec3a5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `app/extensions/fields/include/roboGalleryFieldsAjax.php:122` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/app/extensions/fields/include/roboGalleryFieldsAjax.php
+++ b/app/extensions/fields/include/roboGalleryFieldsAjax.php
@@ -122 +122 @@
+        // FIX: esc_html( $idStr )   /* or esc_attr / wp_kses_post depending on context */
         echo self::getImagesTagsFromIdsStr($idStr);
```

### 🟡 XSS — `includes/rbs_gallery_settings.php:106` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/rbs_gallery_settings.php
+++ b/includes/rbs_gallery_settings.php
@@ -106 +106 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo '<form method="post" action="options.php?tab='.$this->active_tab.'">';
```

### ⚪ DESERIALIZE — `app/extensions/fields/include/roboGalleryFieldsMetaBoxClass.php:200` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/extensions/fields/include/roboGalleryFieldsMetaBoxClass.php
+++ b/app/extensions/fields/include/roboGalleryFieldsMetaBoxClass.php
@@ -200 +200 @@
+				// FIX: json_decode($fieldValue) OR unserialize($fieldValue, ['allowed_classes' => false])
 				$fieldValue = is_serialized($fieldValue) ? unserialize($fieldValue) : $fieldValue;
```

### 🔶 PHP_OBJECT_INJECTION — `app/extensions/fields/include/roboGalleryFieldsMetaBoxClass.php:170` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `cmbre2/includes/CMBRE2_Types.php:105` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/extensions/category/category.class.php:216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/category/category.class.php
+++ b/includes/extensions/category/category.class.php
@@ -216 +216 @@
+            // FIX: esc_html( $postType )   /* or esc_attr / wp_kses_post depending on context */
             echo sprintf('Post type "%s" is not registered', htmlentities($postType));
```

---

```
======================================
Round Summary

Target:          robo-gallery
Version:         5.1.5
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      echo self::getImagesTagsFromIdsStr($idStr);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
