# Vulnerability Scan Report — `apply-online` v2.6.9

- Generated: 2026-07-25 03:01:01Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `50a7879c53c9cabf81c07ef532dc6d3a15882a24d46558a954c51c1ca957808e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 8 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 DESERIALIZE — `rest/class-applyonline-rest-functions.php:146` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/rest/class-applyonline-rest-functions.php
+++ b/rest/class-applyonline-rest-functions.php
@@ -146 +146 @@
+                    // FIX: json_decode($transcript[$key]) OR unserialize($transcript[$key], ['allowed_classes' => false])
                     $transcript[$key] =  maybe_unserialize( $val[0] );
```

### 🟢 XSS — `public/class-applyonline-public.php:546` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/public/class-applyonline-public.php
+++ b/public/class-applyonline-public.php
@@ -546 +546 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters('aol_shortcode_footer', $this->aol_filters_terms($terms, $post->ID), $post, $terms);
```

### 🔵 XSS — `admin/class-applyonline-admin.php:790` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches print, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-applyonline-admin.php
+++ b/admin/class-applyonline-admin.php
@@ -790 +790 @@
+                    // FIX: esc_html( $_GET['aol_page'] )   /* or esc_attr / wp_kses_post depending on context */
                     AND $_GET['aol_page'] == 'print'
```

### 🔵 XSS — `admin/class-applyonline-admin.php:1253` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-applyonline-admin.php
+++ b/admin/class-applyonline-admin.php
@@ -1253 +1253 @@
+            // FIX: esc_html( $_POST['nonce'] )   /* or esc_attr / wp_kses_post depending on context */
             if( !current_user_can('manage_ads') OR !wp_verify_nonce( $_POST['nonce'], 'aol_nonce' ) ) die('Are you nuts?');
```

### 🔵 HEADER_INJECTION — `public/class-applyonline-public.php:146` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches header, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/public/class-applyonline-public.php
+++ b/public/class-applyonline-public.php
@@ -146 +146 @@
+                // FIX: strip CR/LF and sanitize before header( $path )
                 header('Content-Length: ' . filesize($path));
```

### 🔵 XSS — `public/class-applyonline-public.php:149` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/public/class-applyonline-public.php
+++ b/public/class-applyonline-public.php
@@ -149 +149 @@
-                    echo file_get_contents($path); 
+                    // FIX: esc_html( $path )   /* or esc_attr / wp_kses_post depending on context */
+                    echo file_get_contents($path);
```

### 🔵 LFI — `public/class-applyonline-public.php:149` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/public/class-applyonline-public.php
+++ b/public/class-applyonline-public.php
@@ -149 +149 @@
-                    echo file_get_contents($path); 
+                    // FIX: use an allowlist; validate_file($path) and restrict to a known base dir
+                    echo file_get_contents($path);
```

### 🔵 LFI — `public/class-applyonline-public.php:158` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches fopen, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/public/class-applyonline-public.php
+++ b/public/class-applyonline-public.php
@@ -158 +158 @@
+                // FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
                 $fp = fopen($path, 'rb');
```

### 🔵 XSS — `public/class-applyonline-public.php:162` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/public/class-applyonline-public.php
+++ b/public/class-applyonline-public.php
@@ -162 +162 @@
-                if( $result == FALSE ) echo file_get_contents($path); 
+                // FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
+                if( $result == FALSE ) echo file_get_contents($path);
```

### 🔵 LFI — `public/class-applyonline-public.php:162` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/public/class-applyonline-public.php
+++ b/public/class-applyonline-public.php
@@ -162 +162 @@
-                if( $result == FALSE ) echo file_get_contents($path); 
+                // FIX: use an allowlist; validate_file($result) and restrict to a known base dir
+                if( $result == FALSE ) echo file_get_contents($path);
```

## Cross-verified false positives

### ⚫ XSS — `admin/class-applyonline-admin.php:432` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-applyonline-admin.php
+++ b/admin/class-applyonline-admin.php
@@ -432 +432 @@
+                    // FIX: esc_html( $time )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="time" placeholder="<?php esc_attr_e('Time in 24hour format', 'apply-online'); ?>" name="_aol_ad_closing_time" class="datetimepicker" value="<?php echo $time; ?>" />
```

### ⚫ XSS — `admin/class-applyonline-admin.php:954` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-applyonline-admin.php
+++ b/admin/class-applyonline-admin.php
@@ -954 +954 @@
+           // FIX: esc_html( $_GET['app_id'] )   /* or esc_attr / wp_kses_post depending on context */
            if( !current_user_can('manage_ads') OR empty( (int)$_GET['app_id']) ) die('Are you nuts?');
```

### ⚫ XSS — `public/class-applyonline-public.php:478` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/class-applyonline-public.php
+++ b/public/class-applyonline-public.php
@@ -478 +478 @@
+                        // FIX: esc_html( $search_keyword )   /* or esc_attr / wp_kses_post depending on context */
                         echo '<div class="aol-md-10"><input type="text" name="aol_seach_keyword" class="form-control" placeholder="'.esc_html__('Search Keyword', 'apply-online').'" value="'. esc_attr($search_keyword).'"></div>';
```

---

```
======================================
Round Summary

Target:          apply-online
Version:         2.6.9
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive
Candidates:      10  FalsePositives(x-verified): 3
Root Cause:      $transcript[$key] =  maybe_unserialize( $val[0] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
