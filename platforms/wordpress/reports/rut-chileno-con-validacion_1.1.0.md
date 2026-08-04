# Vulnerability Scan Report — `rut-chileno-con-validacion` v1.1.0

- Generated: 2026-08-04 12:22:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5f5ea298f9683cf32cdd5ecae7173397b397263b6dfbbee4757d327bc09b0874`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/class-wc-chilean-bundle-settings.php:138` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-wc-chilean-bundle-settings.php
+++ b/admin/class-wc-chilean-bundle-settings.php
@@ -138 +138 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=wc_chilean_bundle&tab=configuration_options" class="nav-tab <?php echo $active_tab == 'configuration_options' ? 'nav-tab-active' : ''; ?>"><?php _e( 'Ajustes de Plugin', 'wc-chilean-bundle' ); ?></a>
```

### 🟠 XSS — `admin/class-wc-chilean-bundle-settings.php:139` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-wc-chilean-bundle-settings.php
+++ b/admin/class-wc-chilean-bundle-settings.php
@@ -139 +139 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=wc_chilean_bundle&tab=about_us_options" class="nav-tab <?php echo $active_tab == 'about_us_options' ? 'nav-tab-active' : ''; ?>"><?php _e( 'Ajustes Adicionales', 'wc-chilean-bundle' ); ?></a>
```

### 🟢 XSS — `includes/class-wc-chilean-bundle-logic.php:53` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-chilean-bundle-logic.php
+++ b/includes/class-wc-chilean-bundle-logic.php
@@ -53 +53 @@
+// FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p><strong>' . __('Rut') . ':</strong> ' . get_post_meta($order->id, 'Rut', true) . '</p>';
```

---

```
======================================
Round Summary

Target:          rut-chileno-con-validacion
Version:         1.1.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      <a href="?page=wc_chilean_bundle&tab=configuration_options" class="nav-tab <?php
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
