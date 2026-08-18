# Vulnerability Scan Report — `thesis-openhook` v4.3.1

- Generated: 2026-08-18 05:22:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `98d5dde2d783eb1097d315f0ade6cc46106df13c01c96333fab255dc8f34007c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `inc/admin.php:137` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -137 +137 @@
+// FIX: esc_html( $inactive_links )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div id="inactive_theme_links">' . __( 'Customize inactive hook groups: ', 'thesis-openhook' ) . implode( ' | ', $inactive_links ) . '</div>';
```

## Cross-verified false positives

### ⚫ XSS — `inc/admin.php:162` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -162 +162 @@
+	// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 	<div class="main <?php echo esc_attr( $tab ); ?>">
```

---

```
======================================
Round Summary

Target:          thesis-openhook
Version:         4.3.1
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      echo '<div id="inactive_theme_links">' . __( 'Customize inactive hook groups: ',
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
