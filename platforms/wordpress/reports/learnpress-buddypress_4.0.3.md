# Vulnerability Scan Report — `learnpress-buddypress` v4.0.3

- Generated: 2026-08-17 04:41:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8534dd66072ce92c661b410637597ce4bec85820f153e93fa6fceb2859e623af`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| 🔶 axis_review | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `templates/profile/courses.php:115` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/profile/courses.php
+++ b/templates/profile/courses.php
@@ -115 +115 @@
+// FIX: esc_html( $course )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo $course->get_permalink(); ?>">
```

### 🟡 XSS — `templates/profile/courses.php:119` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/profile/courses.php
+++ b/templates/profile/courses.php
@@ -119 +119 @@
+// FIX: esc_html( $user_course )   /* or esc_attr / wp_kses_post depending on context */
 <td class="column-date"><?php echo $user_course->get_start_time( 'd M Y' ); ?></td>
```

### 🟡 XSS — `templates/profile/courses.php:123` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/profile/courses.php
+++ b/templates/profile/courses.php
@@ -123 +123 @@
+// FIX: esc_html( $user_course )   /* or esc_attr / wp_kses_post depending on context */
 <span class="result-percent"><?php echo $user_course->get_percent_result(); ?></span>
```

### 🟡 XSS — `templates/profile/courses.php:128` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/profile/courses.php
+++ b/templates/profile/courses.php
@@ -128 +128 @@
+// FIX: esc_html( $user_course )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $user_course->get_status_label( $status ); ?>
```

### 🟡 XSS — `templates/profile/courses.php:137` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/profile/courses.php
+++ b/templates/profile/courses.php
@@ -137 +137 @@
+// FIX: esc_html( $courses )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $courses->get_offset_text(); ?>
```

### ⚪ XSS — `templates/profile/courses.php:38` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/profile/courses.php
+++ b/templates/profile/courses.php
@@ -38 +38 @@
+				// FIX: esc_html( $query )   /* or esc_attr / wp_kses_post depending on context */
 				class="<?php echo ( $query == $key ) ? 'active' : ''; ?>"><?php echo $filter; ?></a>
```

### 🔶 XSS — `templates/profile/courses.php:38` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          learnpress-buddypress
Version:         4.0.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      <a href="<?php echo $course->get_permalink(); ?>">
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
