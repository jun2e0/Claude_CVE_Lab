# Vulnerability Scan Report — `before-after-image-comparison-slider-for-elementor` v1.8.0

- Generated: 2026-08-02 05:04:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `71a1852d21a525c6badc01c488a3e7fa0075dd96c14cdc106c38266833367de9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/admin-pages.php:62` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/admin-pages.php
+++ b/admin/admin-pages.php
@@ -62 +62 @@
+	        // FIX: esc_html( $_GET['settings-updated'] )   /* or esc_attr / wp_kses_post depending on context */
 	        <?php if ( ! empty( $_GET['settings-updated'] ) ) echo '<div id="message" class="updated"><p><strong>' . __( 'Custom CSS updated.' ) . '</strong></p></div>'; ?>
```

### 🟠 XSS — `admin/admin-pages.php:91` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/admin-pages.php
+++ b/admin/admin-pages.php
@@ -91 +91 @@
+	        // FIX: esc_html( $_GET['settings-updated'] )   /* or esc_attr / wp_kses_post depending on context */
 	        <?php if ( ! empty( $_GET['settings-updated'] ) ) echo '<div id="message" class="updated"><p><strong>' . __( 'Custom JS updated.' ) . '</strong></p></div>'; ?>
```

---

```
======================================
Round Summary

Target:          before-after-image-comparison-slider-for-elementor
Version:         1.8.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <?php if ( ! empty( $_GET['settings-updated'] ) ) echo '<div id="message" class=
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
