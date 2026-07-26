# Vulnerability Scan Report — `donation-thermometer` v2.2.9

- Generated: 2026-07-26 14:58:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bc014e73e544129dbcfcae1a28423ee2977aabed7d9d5d6c1602a28ef3486a6b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 4 |

## Cross-verified false positives

### ⚫ XSS — `donation_therm.php:293` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/donation_therm.php
+++ b/donation_therm.php
@@ -293 +293 @@
+    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
     echo '<a class="nav-tab '.($active_tab == 'settings' ? 'nav-tab-active' : '').'" href="'.esc_url(admin_url('options-general.php?page=thermometer-settings&tab=settings')).'">'.__('Settings','donation-thermometer').'</a>';
```

### ⚫ XSS — `donation_therm.php:294` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/donation_therm.php
+++ b/donation_therm.php
@@ -294 +294 @@
+    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
     echo '<a class="nav-tab '.($active_tab == 'style' ? 'nav-tab-active' : '').'" href="'.esc_url(admin_url('options-general.php?page=thermometer-settings&tab=style')).'">'.__('Custom CSS','donation-thermometer').'</a>';
```

### ⚫ XSS — `donation_therm.php:295` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/donation_therm.php
+++ b/donation_therm.php
@@ -295 +295 @@
+    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
     echo '<a class="nav-tab '.($active_tab == 'preview' ? 'nav-tab-active' : '').'" href="'.esc_url(admin_url('options-general.php?page=thermometer-settings&tab=preview')).'">'.__('Preview','donation-thermometer').'</a>';
```

### ⚫ XSS — `donation_therm.php:296` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/donation_therm.php
+++ b/donation_therm.php
@@ -296 +296 @@
+    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
     echo '<a class="nav-tab '.($active_tab == 'help' ? 'nav-tab-active' : '').'" href="'.esc_url(admin_url('options-general.php?page=thermometer-settings&tab=help')).'">'.__('Help','donation-thermometer').'</a>';
```

---

```
======================================
Round Summary

Target:          donation-thermometer
Version:         2.2.9
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 4
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
