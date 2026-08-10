# Vulnerability Scan Report — `themerain-core` v1.1.9

- Generated: 2026-08-10 10:41:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9729109d9fb8a784402ff8e74823ead1cf730eda42a94e9a12220f8ddcd02cc1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `includes/portfolio/portfolio.php:84` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/portfolio/portfolio.php
+++ b/includes/portfolio/portfolio.php
@@ -84 +84 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'themerain_portfolio_slug', sanitize_title_with_dashes( $_POST['themerain_portfolio_slug'] ) );
```

## Cross-verified false positives

### ⚫ XSS — `includes/fonts/fonts-admin.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/fonts/fonts-admin.php
+++ b/includes/fonts/fonts-admin.php
@@ -36 +36 @@
+				// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php if ( null === $tab ) { echo 'nav-tab-active'; } ?>" href="?page=themerain-fonts"><?php esc_html_e( 'Custom Fonts', 'themerain' ); ?></a>
```

### ⚫ XSS — `includes/fonts/fonts-admin.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/fonts/fonts-admin.php
+++ b/includes/fonts/fonts-admin.php
@@ -37 +37 @@
+				// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php if ( 'adobe-fonts' === $tab ) { echo 'nav-tab-active'; } ?>" href="?page=themerain-fonts&tab=adobe-fonts"><?php esc_html_e( 'Adobe Fonts', 'themerain' ); ?></a>
```

---

```
======================================
Round Summary

Target:          themerain-core
Version:         1.1.9
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      update_option( 'themerain_portfolio_slug', sanitize_title_with_dashes( $_POST['t
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
