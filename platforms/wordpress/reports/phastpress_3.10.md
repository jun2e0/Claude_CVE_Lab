# Vulnerability Scan Report — `phastpress` v3.10

- Generated: 2026-07-27 02:51:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `38ecc13e36b93866a6db7ac28dfdfcc1e261bab98f0548d95a6900bbbff766d9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `sdk/phast.php:5116` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sdk/phast.php
+++ b/sdk/phast.php
@@ -5116 +5116 @@
+// FIX: esc_html( $_SERVER['SERVER_NAME'] )   /* or esc_attr / wp_kses_post depending on context */
 echo self::escape($_SERVER['SERVER_NAME']);
```

### 🟡 XSS — `sdk/phast.php:5134` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sdk/phast.php
+++ b/sdk/phast.php
@@ -5134 +5134 @@
+// FIX: esc_html( $_SERVER['SERVER_NAME'] )   /* or esc_attr / wp_kses_post depending on context */
 echo self::escape($_SERVER['SERVER_NAME']);
```

### 🟢 XSS — `sdk/phast.php:5130` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $message)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sdk/phast.php
+++ b/sdk/phast.php
@@ -5130 +5130 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 echo $message;
```

## Cross-verified false positives

### ⚫ LFI — `sdk/phast.php:9809` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/sdk/phast.php
+++ b/sdk/phast.php
@@ -9809 +9809 @@
+            // FIX: use an allowlist; validate_file($this) and restrict to a known base dir
             $this->content = $this->funcs->file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          phastpress
Version:         3.10
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      echo self::escape($_SERVER['SERVER_NAME']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
