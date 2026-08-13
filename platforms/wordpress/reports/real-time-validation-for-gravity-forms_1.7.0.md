# Vulnerability Scan Report — `real-time-validation-for-gravity-forms` v1.7.0

- Generated: 2026-08-13 02:01:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7a707ee280a9a641f749975ce5b1987035067e7934796a97acb8de996be2b940`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/includes/class-lv-dashboard.php:69` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-lv-dashboard.php
+++ b/admin/includes/class-lv-dashboard.php
@@ -69 +69 @@
+// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 <div class="lv_dashboard_tab_content" id="<?php echo $selected; ?>">
```

### 🟠 LFI — `admin/includes/class-lv-dashboard.php:71` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-lv-dashboard.php
+++ b/admin/includes/class-lv-dashboard.php
@@ -71 +71 @@
+// FIX: use an allowlist; validate_file($selected) and restrict to a known base dir
 <?php include_once LV_ROOT . 'admin/views/lv-tabs-' . $selected . ".phtml"; ?>
```

### 🟠 RCE — `public/includes/lv-all-ajax.php:22` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches extract with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/public/includes/lv-all-ajax.php
+++ b/public/includes/lv-all-ajax.php
@@ -22 +22 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST ) + allowlist
         extract($_POST);
```

### 🟢 XSS — `admin/includes/class-lv-dashboard.php:63` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-lv-dashboard.php
+++ b/admin/includes/class-lv-dashboard.php
@@ -63 +63 @@
+// FIX: esc_html( $tab['class'] )   /* or esc_attr / wp_kses_post depending on context */
 <a class="nav-tab <?php echo $tab['class']; ?> <?php echo ($selected == $name) ? "nav-tab-active" : "" ?>" id="<?php echo $name; ?>-tab"
```

### 🟣 BROKEN_ACCESS_CONTROL — `public/includes/lv-all-ajax.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lv_dismiss_error`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax lv_dismiss_error() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          real-time-validation-for-gravity-forms
Version:         1.7.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      <div class="lv_dashboard_tab_content" id="<?php echo $selected; ?>">
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
