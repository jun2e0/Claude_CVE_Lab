# Vulnerability Scan Report — `tealium` v2.1.22

- Generated: 2026-08-25 00:25:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `85175883ec5b87169c98241ea446522dc47bae29307ea28581c5cf725bf185ca`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### ⚪ XSS — `tealium.options.php:101` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/tealium.options.php
+++ b/tealium.options.php
@@ -101 +101 @@
+    	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
     	<a href="?page=tealium&tab=basic_settings" class="nav-tab <?php echo $active_tab == 'basic_settings' ? 'nav-tab-active' : ''; ?>"><?php _e( 'Basic Settings', 'tealium' ); ?></a>
```

### ⚪ XSS — `tealium.options.php:102` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/tealium.options.php
+++ b/tealium.options.php
@@ -102 +102 @@
+    	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
     	<a href="?page=tealium&tab=advanced_settings" class="nav-tab <?php echo $active_tab == 'advanced_settings' ? 'nav-tab-active' : ''; ?>"><?php _e( 'Advanced Settings', 'tealium' ); ?></a>
```

### ⚪ XSS — `tealium.options.php:103` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/tealium.options.php
+++ b/tealium.options.php
@@ -103 +103 @@
+    	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
     	<a href="?page=tealium&tab=data_export" class="nav-tab <?php echo $active_tab == 'data_export' ? 'nav-tab-active' : ''; ?>"><?php _e( 'Variable Bulk Export', 'tealium' ); ?></a>
```

---

```
======================================
Round Summary

Target:          tealium
Version:         2.1.22
Finding:         xss via echo
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      <a href="?page=tealium&tab=basic_settings" class="nav-tab <?php echo $active_tab
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
