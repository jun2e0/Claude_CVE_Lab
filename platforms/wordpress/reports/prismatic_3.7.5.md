# Vulnerability Scan Report — `prismatic` v3.7.5

- Generated: 2026-07-19 08:01:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3fff05f3f011606b72413628726360b197e07f87427c94cfa0ab9d7d55a12af2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/settings-reset.php:41` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/settings-reset.php
+++ b/inc/settings-reset.php
@@ -41 +41 @@
+					// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo prismatic_dismiss_notice_link($tab); ?>
```

### 🟢 XSS — `inc/settings-display.php:46` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/settings-display.php
+++ b/inc/settings-display.php
@@ -46 +46 @@
+// FIX: esc_html( $tab_href )   /* or esc_attr / wp_kses_post depending on context */
 echo '<a href="'. $tab_href .'&tab='. $key .'" class="nav-tab nav-'. $key . $active .'">'. $value .'</a>';
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `inc/settings-reset.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/inc/settings-reset.php
+++ b/inc/settings-reset.php
@@ -101 +101 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $location, home_url() ) )
 wp_redirect($location);
```

### ⚫ XSS — `inc/settings-display.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/settings-display.php
+++ b/inc/settings-display.php
@@ -36 +36 @@
+	// FIX: esc_html( $tab_active )   /* or esc_attr / wp_kses_post depending on context */
 	<div class="wrap wrap-<?php echo esc_attr($tab_active); ?>">
```

---

```
======================================
Round Summary

Target:          prismatic
Version:         3.7.5
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      <?php echo prismatic_dismiss_notice_link($tab); ?>
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
