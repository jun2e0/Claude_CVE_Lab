# Vulnerability Scan Report — `qwiz-online-quizzes-and-flashcards` v4.03

- Generated: 2026-09-17 13:35:32Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `be6611f44eec14d099e7a5a87a8733ae66a9ac9dea162b6a09629a4ebe018646`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 11 |
| 🔶 axis_review | 3 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `qwizcards-plugin.php:327` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/qwizcards-plugin.php
+++ b/qwizcards-plugin.php
@@ -327 +327 @@
+      // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
       error_log ('[qwizcards-plugin.php > qwiz_get_dataset_questions] $_POST: ' . print_r ($_POST, true));
```

### 🟠 XSS — `qwizcards-plugin.php:514` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/qwizcards-plugin.php
+++ b/qwizcards-plugin.php
@@ -514 +514 @@
+      // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
       error_log ('[qwizcards-plugin.php > qwiz_process_embeds] $_POST: ' . print_r ($_POST, true));
```

### 🟠 XSS — `qwizcards-plugin.php:540` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/qwizcards-plugin.php
+++ b/qwizcards-plugin.php
@@ -540 +540 @@
+      // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
       error_log ('[qwizcards-plugin.php > qwiz_erase_update_msg] $_POST: ' . print_r ($_POST, true));
```

### 🟠 XSS — `qwizcards-plugin.php:632` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/qwizcards-plugin.php
+++ b/qwizcards-plugin.php
@@ -632 +632 @@
+      // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
       error_log ('[qwizcards-plugin.php > qwiz_generate_custom_feedback] $_POST: ' . print_r ($_POST, true));
```

### 🟠 XSS — `qwizcards-plugin.php:705` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/qwizcards-plugin.php
+++ b/qwizcards-plugin.php
@@ -705 +705 @@
+      // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
       error_log ('[qwizcards-plugin.php > qwiz_generate_help_response] $_POST: ' . print_r ($_POST, true));
```

### 🟠 XSS — `qwizcards-plugin.php:781` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/qwizcards-plugin.php
+++ b/qwizcards-plugin.php
@@ -781 +781 @@
+      // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
       error_log ('[qwizcards-plugin.php > qwiz_hotspot_ai_assist] $_POST: ' . print_r ($_POST, true));
```

### 🟠 XSS — `qwizcards-plugin.php:850` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/qwizcards-plugin.php
+++ b/qwizcards-plugin.php
@@ -850 +850 @@
+      // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
       error_log ('[qwizcards-plugin.php > qwiz_hotspot_ai_assist_refine] $_POST: ' . print_r ($_POST, true));
```

### 🟠 XSS — `qwizcards-plugin.php:1821` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/qwizcards-plugin.php
+++ b/qwizcards-plugin.php
@@ -1821 +1821 @@
+      // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
       error_log ('[qwizcards-plugin.php > qwiz_textentry_suggestions] $_POST: ' . print_r ($_POST, true));
```

### 🟠 XSS — `qwizcards-plugin.php:1837` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/qwizcards-plugin.php
+++ b/qwizcards-plugin.php
@@ -1837 +1837 @@
+      // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
       error_log ('[qwizcards-plugin.php > qwiz_textentry_suggestions] $_POST: ' . print_r ($_POST, true));
```

### 🟠 XSS — `qwizcards-plugin.php:2229` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/qwizcards-plugin.php
+++ b/qwizcards-plugin.php
@@ -2229 +2229 @@
+      // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
       error_log ('[qwizcards-plugin.php > qwiz_save_dataset_json] $_POST:' . print_r ($_POST, true));
```

### 🟠 XSS — `qwizcards-plugin.php:2485` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/qwizcards-plugin.php
+++ b/qwizcards-plugin.php
@@ -2485 +2485 @@
+      // FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
       error_log ('[qwizcards-plugin.php > qwiz_verify_token] $_REQUEST: ' . print_r ($_REQUEST, true));
```

### ⚪ XSS — `browse_dataset_questions.php:7` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/browse_dataset_questions.php
+++ b/browse_dataset_questions.php
@@ -7 +7 @@
+   // FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
    error_log ('[browse_dataset_questions.php] $_REQUEST: ' . print_r ($_REQUEST, true));
```

### 🔶 BROKEN_ACCESS_CONTROL — `qwizcards-plugin.php:537` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler qwiz_erase_update_msg is [NO-GUARD | HIGH] with guard=wp_ajax_erase_update_msg,wp_ajax_nopriv_erase_update_msg and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `qwizcards-plugin.php:2226` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler qwiz_save_dataset_json is [NO-GUARD | HIGH] with guard=wp_ajax_nopriv_qwiz_save_dataset_json,wp_ajax_qwiz_save_dataset_json and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `qwizcards-plugin.php:2273` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler qwiz_get_dataset_questions_feedback is [NO-GUARD | HIGH] with guard=wp_ajax_nopriv_qwiz_get_dataset_questions_feedback,wp_ajax_qwiz_get_dataset_questions_feedback and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `qwizcards-plugin.php:2753` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/qwizcards-plugin.php
+++ b/qwizcards-plugin.php
@@ -2753 +2753 @@
+// FIX: esc_html( $body )   /* or esc_attr / wp_kses_post depending on context */
 error_log ('[qwizcards-plugin.php > qwiz_check_session_id] $body: ' . print_r ($body, true));
```

---

```
======================================
Round Summary

Target:          qwiz-online-quizzes-and-flashcards
Version:         4.03
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      15  FalsePositives(x-verified): 1
Root Cause:      error_log ('[qwizcards-plugin.php > qwiz_get_dataset_questions] $_POST: ' . prin
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
