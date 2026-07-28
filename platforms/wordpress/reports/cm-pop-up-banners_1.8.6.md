# Vulnerability Scan Report — `cm-pop-up-banners` v1.8.6

- Generated: 2026-07-28 01:30:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8a941567e9b19fecddc994d98d897faef21a159f499456bcda2d9456167faad4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |

> Knowledge base has 9 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `libs/wpalchemy/metaboxes/cm-help-items-options.php:76` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/wpalchemy/metaboxes/cm-help-items-options.php
+++ b/libs/wpalchemy/metaboxes/cm-help-items-options.php
@@ -76 +76 @@
+// FIX: json_decode($activityDates) OR unserialize($activityDates, ['allowed_classes' => false])
 $activityDates = maybe_unserialize($activityDates[0]);
```

### 🟡 DESERIALIZE — `libs/wpalchemy/metaboxes/cm-help-items-options.php:84` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/wpalchemy/metaboxes/cm-help-items-options.php
+++ b/libs/wpalchemy/metaboxes/cm-help-items-options.php
@@ -84 +84 @@
+// FIX: json_decode($activityDays) OR unserialize($activityDays, ['allowed_classes' => false])
 $activityDays = maybe_unserialize($activityDays[0]);
```

### 🟡 XSS — `package/cminds-free.php:2778` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/package/cminds-free.php
+++ b/package/cminds-free.php
@@ -2778 +2778 @@
+// FIX: esc_html( $_SERVER['SERVER_SOFTWARE'] )   /* or esc_attr / wp_kses_post depending on context */
 Web Server Info:          <?php echo $_SERVER['SERVER_SOFTWARE'] . "\n"; ?>
```

### 🟢 LFI — `backend/classes/CMPOPFLY_Import_Export.php:146` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/backend/classes/CMPOPFLY_Import_Export.php
+++ b/backend/classes/CMPOPFLY_Import_Export.php
@@ -146 +146 @@
+// FIX: use an allowlist; validate_file($json_data) and restrict to a known base dir
 $json_data = json_decode(file_get_contents($file['tmp_name']), true);
```

### 🟢 DESERIALIZE — `backend/classes/CMPopUpBannersBackend.php:639` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $postId)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/backend/classes/CMPopUpBannersBackend.php
+++ b/backend/classes/CMPopUpBannersBackend.php
@@ -639 +639 @@
+// FIX: json_decode($activityDates) OR unserialize($activityDates, ['allowed_classes' => false])
 $activityDates = maybe_unserialize($metaDates[0]);
```

### 🟢 DESERIALIZE — `backend/classes/CMPopUpBannersBackend.php:650` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $postId)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/backend/classes/CMPopUpBannersBackend.php
+++ b/backend/classes/CMPopUpBannersBackend.php
@@ -650 +650 @@
+// FIX: json_decode($metaDays) OR unserialize($metaDays, ['allowed_classes' => false])
 $metaDays = maybe_unserialize($metaDays[0]);
```

### 🟢 DESERIALIZE — `shared/classes/CMPopUpBannersShared.php:113` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/shared/classes/CMPopUpBannersShared.php
+++ b/shared/classes/CMPopUpBannersShared.php
@@ -113 +113 @@
+// FIX: json_decode($widgetConfig) OR unserialize($widgetConfig, ['allowed_classes' => false])
 $widgetConfig       = maybe_unserialize( $widget[ '_cm_advertisement_items_custom_fields' ][ 0 ] );
```

### 🔵 XSS — `package/cminds-free.php:2902` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/package/cminds-free.php
+++ b/package/cminds-free.php
@@ -2902 +2902 @@
+				// FIX: esc_html( $_POST['cminds-sysinfo'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo wp_strip_all_tags($_POST['cminds-sysinfo']);
```

### ⚪ OPEN_REDIRECT — `package/cminds-free.php:129` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/package/cminds-free.php
+++ b/package/cminds-free.php
@@ -129 +129 @@
+                    // FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
                     wp_redirect($url);
```

---

```
======================================
Round Summary

Target:          cm-pop-up-banners
Version:         1.8.6
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      $activityDates = maybe_unserialize($activityDates[0]);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
