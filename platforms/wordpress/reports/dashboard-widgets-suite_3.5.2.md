# Vulnerability Scan Report — `dashboard-widgets-suite` v3.5.2

- Generated: 2026-07-25 02:03:38Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `4c01e01a88f536521eccc8e5f2cc002ce36b6b4accf48a1704d929e3cfdb30be`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/settings-reset.php:53` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/settings-reset.php
+++ b/inc/settings-reset.php
@@ -53 +53 @@
+					// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo dashboard_widgets_suite_dismiss_notice_link($tab); ?>
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `inc/settings-reset.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/inc/settings-reset.php
+++ b/inc/settings-reset.php
@@ -113 +113 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $location, home_url() ) )
 wp_redirect($location);
```

---

```
======================================
Round Summary

Target:          dashboard-widgets-suite
Version:         3.5.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      <?php echo dashboard_widgets_suite_dismiss_notice_link($tab); ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
