# Vulnerability Scan Report — `image-uploader-for-welcart` v1.4.6

- Generated: 2026-08-11 05:19:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cd790ba91653f962a125b25bb35b78d2666f78d92db52af23964827f125de180`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `image-uploader-for-welcart.php:78` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/image-uploader-for-welcart.php
+++ b/image-uploader-for-welcart.php
@@ -78 +78 @@
+// FIX: esc_html( $setting['view'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<ul id="iu4w-ul"'.( isset( $setting['view'] ) && $setting['view'] == 1 ? ' class="editor"' : '' ).'>'.join( $iu4w_li ).'</ul>'."\n";
```

### 🟢 XSS — `image-uploader-for-welcart.php:86` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/image-uploader-for-welcart.php
+++ b/image-uploader-for-welcart.php
@@ -86 +86 @@
+// FIX: esc_html( $setting['view'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" id="iu4w_view" name="iu4w_view" value="<?php echo ( isset( $setting['view'] ) ? $setting['view'] : 0 ); ?>" />
```

### 🔶 SQL_INJECTION — `image-uploader-for-welcart.php:299` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $results reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `image-uploader-for-welcart.php:397` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $results reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          image-uploader-for-welcart
Version:         1.4.6
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      echo '<ul id="iu4w-ul"'.( isset( $setting['view'] ) && $setting['view'] == 1 ? '
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
