# Vulnerability Scan Report — `cf7-coder` v1.0.1

- Generated: 2026-09-01 23:25:36Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f941aee87bea5c2988fd087248f0d2904ed7c8116a162cff8b4d5bccf79a61f3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `cf7-coder.php:117` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/cf7-coder.php
+++ b/cf7-coder.php
@@ -117 +117 @@
+            // FIX: esc_html( $redirect_enabled )   /* or esc_attr / wp_kses_post depending on context */
             <div id="wpcf7-redirect-url-wrap" style="margin-top: 8px; <?php echo $redirect_enabled ? '' : 'display: none;'; ?>">
```

### 🟠 XSS — `cf7-coder.php:190` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/cf7-coder.php
+++ b/cf7-coder.php
@@ -190 +190 @@
+            // FIX: esc_html( $ga_event )   /* or esc_attr / wp_kses_post depending on context */
             <div id="wpcf7-ga-event-wrap" style="margin-top: 8px; <?php echo ! empty( $ga_event ) ? '' : 'display: none;'; ?>">
```

### 🟠 XSS — `cf7-coder.php:220` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/cf7-coder.php
+++ b/cf7-coder.php
@@ -220 +220 @@
+            // FIX: esc_html( $auto_hide_message )   /* or esc_attr / wp_kses_post depending on context */
             <div id="wpcf7-auto-hide-wrap" style="margin-top: 8px; <?php echo ! empty( $auto_hide_message ) ? '' : 'display: none;'; ?>">
```

### 🟠 OPTIONS_WRITE — `cf7-coder.php:258` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/cf7-coder.php
+++ b/cf7-coder.php
@@ -258 +258 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'wpcf7_load_assets_shortcode', $load_assets_shortcode );
```

---

```
======================================
Round Summary

Target:          cf7-coder
Version:         1.0.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      <div id="wpcf7-redirect-url-wrap" style="margin-top: 8px; <?php echo $redirect_e
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
