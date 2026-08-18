# Vulnerability Scan Report — `shiftcontroller` v4.9.96

- Generated: 2026-08-18 05:24:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `22f826913b64d91b350eedc46dc9401e382058eae9949b2d2c7564a2fe88b158`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `sh4/upgrade3/controller.php:285` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sh4/upgrade3/controller.php
+++ b/sh4/upgrade3/controller.php
@@ -285 +285 @@
+		// FIX: esc_html( $offset )   /* or esc_attr / wp_kses_post depending on context */
 		echo "NEW EMPLOYEES: " . $offset . '-' . ($offset + count($newEmployeesIds) ) . '/' . $totalCount . '<br>';
```

### 🟠 XSS — `sh4/upgrade3/controller.php:429` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sh4/upgrade3/controller.php
+++ b/sh4/upgrade3/controller.php
@@ -429 +429 @@
+		// FIX: esc_html( $offset )   /* or esc_attr / wp_kses_post depending on context */
 		echo "NEW SHIFTS: " . $offset . '-' . ($offset + count( $newShiftIds )) . '/' . $totalCount . '<br>';
```

### 🟠 XSS — `sh4/upgrade3/controller.php:437` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sh4/upgrade3/controller.php
+++ b/sh4/upgrade3/controller.php
@@ -437 +437 @@
+// FIX: esc_html( $to )   /* or esc_attr / wp_kses_post depending on context */
 echo '<a href="' . $to . '">next</a>' . '<br>';
```

### 🟢 XSS — `hc3/_wordpress/abstract/plugin.php:739` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $thing)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/hc3/_wordpress/abstract/plugin.php
+++ b/hc3/_wordpress/abstract/plugin.php
@@ -739 +739 @@
+// FIX: esc_html( $thing )   /* or esc_attr / wp_kses_post depending on context */
 print_r( $thing );
```

### 🔶 PHP_OBJECT_INJECTION — `hc3/_wordpress/settings.php:22` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          shiftcontroller
Version:         4.9.96
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      echo "NEW EMPLOYEES: " . $offset . '-' . ($offset + count($newEmployeesIds) ) . 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
