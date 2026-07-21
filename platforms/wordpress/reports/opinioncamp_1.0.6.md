# Vulnerability Scan Report — `opinioncamp` v1.0.6

- Generated: 2026-07-17 17:43:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cc4f9bb57c15c68bd97c8e475ef747914c51aba52252dbb2878d9f5546a3a2ff`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `inc/Api/Answer.php:37` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/Api/Answer.php
+++ b/inc/Api/Answer.php
@@ -37 +37 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $question )   /* never interpolate raw */
 $question = DB::get_row(
```

## Cross-verified false positives

### ⚫ SQLI — `inc/Api/Question.php:135` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Api/Question.php
+++ b/inc/Api/Question.php
@@ -135 +135 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $question )   /* never interpolate raw */
         $question = $wpdb->get_row($wpdb->prepare("SELECT * FROM {$questions_table} WHERE id = %s", $question_id));
```

---

```
======================================
Round Summary

Target:          opinioncamp
Version:         1.0.6
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $question = DB::get_row(
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
