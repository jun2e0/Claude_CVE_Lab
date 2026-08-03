# Vulnerability Scan Report — `open-graphite` v1.7.1

- Generated: 2026-08-03 06:24:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8944f36d5eaf91a69864948f08558ddf6b58e34d555b6830b4783b2daecbf3ba`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 8 |

## Findings (candidates / confirmed)

### 🟢 XSS — `_open_graphite.php:164` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/_open_graphite.php
+++ b/_open_graphite.php
@@ -164 +164 @@
+// FIX: esc_html( $open_graphite_post_type )   /* or esc_attr / wp_kses_post depending on context */
 <option value="article"<?php if($open_graphite_post_type == "article") { echo " selected"; } ?>><?php _e( 'article', 'open-graphite' ); ?></option>
```

### 🟢 XSS — `_open_graphite.php:168` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/_open_graphite.php
+++ b/_open_graphite.php
@@ -168 +168 @@
+// FIX: esc_html( $open_graphite_post_type )   /* or esc_attr / wp_kses_post depending on context */
 <option value="books.genre"<?php if($open_graphite_post_type == "books.genre") { echo " selected"; } ?>><?php _e( 'books.genre', 'open-graphite' ); ?></option>
```

### 🟢 XSS — `_open_graphite.php:174` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/_open_graphite.php
+++ b/_open_graphite.php
@@ -174 +174 @@
+// FIX: esc_html( $open_graphite_post_type )   /* or esc_attr / wp_kses_post depending on context */
 <option value="music.album"<?php if($open_graphite_post_type == "music.album") { echo " selected"; } ?>><?php _e( 'music.album', 'open-graphite' ); ?></option>
```

### 🟢 XSS — `_open_graphite.php:180` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/_open_graphite.php
+++ b/_open_graphite.php
@@ -180 +180 @@
+// FIX: esc_html( $open_graphite_post_type )   /* or esc_attr / wp_kses_post depending on context */
 <option value="video.episode"<?php if($open_graphite_post_type == "video.episode") { echo " selected"; } ?>><?php _e( 'video.episode', 'open-graphite' ); ?></option>
```

### 🟢 XSS — `_open_graphite.php:187` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/_open_graphite.php
+++ b/_open_graphite.php
@@ -187 +187 @@
+// FIX: esc_html( $open_graphite_post_type )   /* or esc_attr / wp_kses_post depending on context */
 <option value="business.business"<?php if($open_graphite_post_type == "business.business") { echo " selected"; } ?>><?php _e( 'business.business', 'open-graphite' ); ?></option>
```

### 🟢 XSS — `_open_graphite.php:191` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/_open_graphite.php
+++ b/_open_graphite.php
@@ -191 +191 @@
+// FIX: esc_html( $open_graphite_post_type )   /* or esc_attr / wp_kses_post depending on context */
 <option value="product.group"<?php if($open_graphite_post_type == "product.group") { echo " selected"; } ?>><?php _e( 'product.group', 'open-graphite' ); ?></option>
```

### 🟢 XSS — `_open_graphite.php:224` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/_open_graphite.php
+++ b/_open_graphite.php
@@ -224 +224 @@
+// FIX: esc_html( $description_char_limit )   /* or esc_attr / wp_kses_post depending on context */
 <textarea id="_open_graph_description" name="_open_graph_description" maxlength="<?php if($description_char_limit) { echo $description_char_limit; } else { echo $the_ogvar['default_desc_chars']; } ?>"><?php if ($open_graphite_description) { echo $open_graphite_description; } else { echo strip_tags(get_the_excerpt()); } ?></textarea>
```

### 🟢 XSS — `_open_graphite.php:232` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/_open_graphite.php
+++ b/_open_graphite.php
@@ -232 +232 @@
+// FIX: esc_html( $description_char_limit )   /* or esc_attr / wp_kses_post depending on context */
 <textarea id="_open_graph_description" name="_open_graph_description" maxlength="<?php if($description_char_limit) { echo $description_char_limit; } else { echo $the_ogvar['default_desc_chars']; } ?>"><?php if ($open_graphite_description) { echo $open_graphite_description; } else { echo strip_tags(get_the_excerpt()); } ?></textarea>
```

---

```
======================================
Round Summary

Target:          open-graphite
Version:         1.7.1
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      <option value="article"<?php if($open_graphite_post_type == "article") { echo " 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
