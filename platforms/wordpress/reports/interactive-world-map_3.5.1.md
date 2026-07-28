# Vulnerability Scan Report — `interactive-world-map` v3.5.1

- Generated: 2026-07-28 05:22:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c231436e5618a9e4e9f7be3b9a94923ed467b69d8b67148d3630fcfd8b360a52`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🟡 likely_true_positive_semgrep | 4 |
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 XSS — `freeworldcontinentmap.php:700` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/freeworldcontinentmap.php
+++ b/freeworldcontinentmap.php
@@ -700 +700 @@
+// FIX: esc_html( $info )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters('the_content',$info);
```

### 🟠 XSS — `freeworldcontinentmap.php:748` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/freeworldcontinentmap.php
+++ b/freeworldcontinentmap.php
@@ -748 +748 @@
+// FIX: esc_html( $info )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters('the_content',$info);
```

### 🟠 LFI — `freeworldcontinentmap.php:1236` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/freeworldcontinentmap.php
+++ b/freeworldcontinentmap.php
@@ -1236 +1236 @@
+        // FIX: use an allowlist; validate_file($hwnd) and restrict to a known base dir
         $hwnd = fopen($_FILES['import_file']["tmp_name"],'r');
```

### 🟠 PATH_TRAVERSAL — `freeworldcontinentmap.php:1290` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/freeworldcontinentmap.php
+++ b/freeworldcontinentmap.php
@@ -1290 +1290 @@
+        // FIX: sanitize_file_name( basename( $_FILES['import_file'] ) ) + base-dir containment check
         unlink($_FILES['import_file']["tmp_name"]);
```

### 🟠 LFI — `maptools.php:102` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/maptools.php
+++ b/maptools.php
@@ -102 +102 @@
+    // FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
     $fh = fopen($_FILES['csv-file']['tmp_name'], 'r');
```

### 🟠 PATH_TRAVERSAL — `maptools.php:128` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/maptools.php
+++ b/maptools.php
@@ -128 +128 @@
+    // FIX: sanitize_file_name( basename( $_FILES['csv-file'] ) ) + base-dir containment check
     unlink($_FILES['csv-file']['tmp_name']);
```

### 🟡 XSS — `editstatesconfig.php:521` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/editstatesconfig.php
+++ b/editstatesconfig.php
@@ -521 +521 @@
+// FIX: esc_html( $vals['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <div style="" id="stateinfo-<?php echo $vals['id']?>" class="stateinfo">
```

### 🟡 XSS — `editstatesconfig.php:534` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/editstatesconfig.php
+++ b/editstatesconfig.php
@@ -534 +534 @@
+// FIX: esc_html( $vals['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <label><input type="radio" name="URLswitch[<?php echo $vals['id']?>]" id="n<?php echo $vals['id']?>" value="nill" <?php echo $rad_nill?> autocomplete="off">&nbsp;<?php echo __('Nothing', 'freeworld-html5-map'); ?></label> <span class="tipsy-q" original-title="<?php esc_attr_e('Do not react on mouse clicks', 'freeworld-html5-map'); ?>">[?]</span>&nbsp;&nbsp;&nbsp;
```

### 🟡 XSS — `editstatesconfig.php:543` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/editstatesconfig.php
+++ b/editstatesconfig.php
@@ -543 +543 @@
+// FIX: esc_html( $style_area )   /* or esc_attr / wp_kses_post depending on context */
 <div style="<?php echo $style_area; ?>" id="stateDescr<?php echo $vals['id']?>"><br />
```

### 🟡 XSS — `editstatesconfig.php:574` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/editstatesconfig.php
+++ b/editstatesconfig.php
@@ -574 +574 @@
+// FIX: esc_html( $vals['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <label><input name="hidden[<?php echo $vals['id']?>]" type="radio" value="show" <?php if (!isset($vals['hidden'])) echo 'checked="checked"'; ?> /> <?php echo __('show', 'freeworld-html5-map'); ?></label>
```

### 🔵 XSS — `editstatesconfig.php:292` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/editstatesconfig.php
+++ b/editstatesconfig.php
@@ -292 +292 @@
+        // FIX: esc_html( $sId )   /* or esc_attr / wp_kses_post depending on context */
         jQuery('#image-<?php echo $sId ?>, #bulk_image_url').click(function () {
```

### 🔵 XSS — `editstatesconfig.php:438` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/editstatesconfig.php
+++ b/editstatesconfig.php
@@ -438 +438 @@
+            // FIX: esc_html( $vals['id'] )   /* or esc_attr / wp_kses_post depending on context */
             <option value="<?php echo $vals['id']?>" <?php echo $sId == $vals['id'] ? ' selected' : ''?>><?php echo preg_replace('/^\s?<!--\s*?(.+?)\s*?-->\s?$/', '\1', $vals['name']); ?></option>
```

### 🔵 XSS — `mapslist.php:74` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/mapslist.php
+++ b/mapslist.php
@@ -74 +74 @@
+// FIX: esc_html( $map_id )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="map_id" value="<?php echo implode(',', $map_id) ?>">
```

## Cross-verified false positives

### ⚫ XSS — `editstatesconfig.php:529` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/editstatesconfig.php
+++ b/editstatesconfig.php
@@ -529 +529 @@
+// FIX: esc_html( $vals['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <span class="title"><?php echo __('Shortname:', 'freeworld-html5-map'); ?> </span><input class="" type="text" name="shortname[<?php echo $vals['id']?>]" value="<?php echo esc_attr($vals['shortname']) ?>" />
```

### ⚫ XSS — `editstatesconfig.php:538` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/editstatesconfig.php
+++ b/editstatesconfig.php
@@ -538 +538 @@
+// FIX: esc_html( $vals['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <span class="title"><?php echo __('URL:', 'freeworld-html5-map'); ?> </span><input style="width: 240px;" class="" type="text" name="URL[<?php echo $vals['id']?>]" id="URL<?php echo $vals['id']?>" value="<?php echo esc_attr($vals['link']) ?>" />
```

### ⚫ XSS — `editstatesconfig.php:553` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/editstatesconfig.php
+++ b/editstatesconfig.php
@@ -553 +553 @@
+// FIX: esc_html( $vals['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <span class="title"><?php echo __('Area color:', 'freeworld-html5-map'); ?> </span><input class="color colorSimple" type="text" name="color[<?php echo $vals['id']?>]" value="<?php echo esc_attr($vals['color_map']) ?>" style="background-color: #<?php echo $vals['color_map']?>"  />
```

### ⚫ XSS — `editstatesconfig.php:557` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/editstatesconfig.php
+++ b/editstatesconfig.php
@@ -557 +557 @@
+// FIX: esc_html( $vals['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <span class="title"><?php echo __('Area hover color:', 'freeworld-html5-map'); ?> </span><input class="color colorOver" type="text" name="color_[<?php echo $vals['id']?>]" value="<?php echo esc_attr($vals['color_map_over']) ?>" style="background-color: #<?php echo $vals['color_map_over']?>"  />
```

### ⚫ XSS — `editstatesconfig.php:563` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/editstatesconfig.php
+++ b/editstatesconfig.php
@@ -563 +563 @@
+// FIX: esc_html( $vals['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <input class="" type="text" id="image-<?php echo $vals['id']?>" name="image[<?php echo $vals['id']?>]" value="<?php echo esc_attr($vals['image']) ?>" />
```

### ⚫ XSS — `editstatesconfig.php:570` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/editstatesconfig.php
+++ b/editstatesconfig.php
@@ -570 +570 @@
+        // FIX: esc_html( $sId )   /* or esc_attr / wp_kses_post depending on context */
         <label style="margin-left:20px; cursor: default"><span style="color: #666">ID: <?php echo esc_html('st'.$sId) ?> </span><span class="tipsy-q" original-title="<?php esc_attr_e('Use this ID when interacting with the map via API', 'freeworld-html5-map'); ?>">[?]</span></label>
```

---

```
======================================
Round Summary

Target:          interactive-world-map
Version:         3.5.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      13  FalsePositives(x-verified): 6
Root Cause:      echo apply_filters('the_content',$info);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
