# Vulnerability Scan Report — `apcu-manager` v4.5.4

- Generated: 2026-08-03 03:02:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `00524fcd183950b4585c9ba424a2546dba0d2864183802cc9dc510dac142e98b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `includes/system/class-option.php:210` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/includes/system/class-option.php
+++ b/includes/system/class-option.php
@@ -210 +210 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_site_option( APCM_PRODUCT_ABBREVIATION . '_' . $option, $value );
```

### ⚪ XSS — `admin/partials/apcu-manager-admin-settings-main.php:78` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/apcu-manager-admin-settings-main.php
+++ b/admin/partials/apcu-manager-admin-settings-main.php
@@ -78 +78 @@
+            // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
             " class="nav-tab <?php echo 'wpcli' === $active_tab ? 'nav-tab-active' : ''; ?>" style="float:right;">WP-CLI</a>
```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/apcu-manager-admin-settings-main.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/apcu-manager-admin-settings-main.php
+++ b/admin/partials/apcu-manager-admin-settings-main.php
@@ -51 +51 @@
+		// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		" class="nav-tab <?php echo 'misc' === $active_tab ? 'nav-tab-active' : ''; ?>"><?php esc_html_e( 'Options', 'apcu-manager' ); ?></a>
```

### ⚫ XSS — `admin/partials/apcu-manager-admin-settings-main.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/apcu-manager-admin-settings-main.php
+++ b/admin/partials/apcu-manager-admin-settings-main.php
@@ -64 +64 @@
+		// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		" class="nav-tab <?php echo 'about' === $active_tab ? 'nav-tab-active' : ''; ?>" style="float:right;"><?php esc_html_e( 'About', 'apcu-manager' ); ?></a>
```

---

```
======================================
Round Summary

Target:          apcu-manager
Version:         4.5.4
Finding:         options_write via update_site_option
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      return update_site_option( APCM_PRODUCT_ABBREVIATION . '_' . $option, $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
