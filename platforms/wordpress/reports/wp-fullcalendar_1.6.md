# Vulnerability Scan Report — `wp-fullcalendar` v1.6

- Generated: 2026-07-24 05:40:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f68065cc3588bbf2bf890d0ae70a4307270f9a105df3ff061aaabb4476f3429c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `wp-fullcalendar.php:254` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-fullcalendar.php
+++ b/wp-fullcalendar.php
@@ -254 +254 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters('wpfc_qtip_content', $content);
```

## Cross-verified false positives

### ⚫ XSS — `wp-fullcalendar.php:312` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-fullcalendar.php
+++ b/wp-fullcalendar.php
@@ -312 +312 @@
+			// FIX: esc_html( $args['month'] )   /* or esc_attr / wp_kses_post depending on context */
 			WPFC.month = <?php echo esc_js(self::$args['month']); ?>;
```

### ⚫ XSS — `wp-fullcalendar.php:313` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-fullcalendar.php
+++ b/wp-fullcalendar.php
@@ -313 +313 @@
+			// FIX: esc_html( $args['year'] )   /* or esc_attr / wp_kses_post depending on context */
 			WPFC.year = <?php echo esc_js(self::$args['year']); ?>;
```

---

```
======================================
Round Summary

Target:          wp-fullcalendar
Version:         1.6
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      echo apply_filters('wpfc_qtip_content', $content);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
