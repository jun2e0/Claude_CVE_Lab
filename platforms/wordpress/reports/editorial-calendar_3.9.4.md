# Vulnerability Scan Report — `editorial-calendar` v3.9.4

- Generated: 2026-07-23 12:58:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4f1bb6e9c2cebb1fafcfb5111a813e4ebd3682456def26012e6af66b8d2eba92`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 5 |

## Findings (candidates / confirmed)

### 🟢 XSS — `edcal.php:224` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/edcal.php
+++ b/edcal.php
@@ -224 +224 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 edcal.weeksPref = <?php echo (get_option("edcal_weeks_pref")); ?>;
```

### 🟢 XSS — `edcal.php:232` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/edcal.php
+++ b/edcal.php
@@ -232 +232 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 edcal.authorPref = <?php echo (get_option("edcal_author_pref")); ?>;
```

### 🟢 XSS — `edcal.php:240` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/edcal.php
+++ b/edcal.php
@@ -240 +240 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 edcal.timePref = <?php echo (get_option("edcal_time_pref")); ?>;
```

### 🟢 XSS — `edcal.php:248` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/edcal.php
+++ b/edcal.php
@@ -248 +248 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 edcal.wheelScrollPref = <?php echo (get_option("edcal_wheelscroll_pref")); ?>;
```

### 🟢 XSS — `edcal.php:256` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/edcal.php
+++ b/edcal.php
@@ -256 +256 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 edcal.statusPref = <?php echo (get_option("edcal_status_pref")); ?>;
```

---

```
======================================
Round Summary

Target:          editorial-calendar
Version:         3.9.4
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      edcal.weeksPref = <?php echo (get_option("edcal_weeks_pref")); ?>;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
