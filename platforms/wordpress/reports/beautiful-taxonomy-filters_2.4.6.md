# Vulnerability Scan Report — `beautiful-taxonomy-filters` v2.4.6

- Generated: 2026-08-18 05:25:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `31a9885fec6517bdc6369ccdd6ba0ff3b430d2178a0ab072dfb633335769a3ff`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `public/class-beautiful-taxonomy-filters-public.php:158` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=beautiful_taxonomy_filters_custom_css)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/admin-display.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/admin-display.php
+++ b/admin/partials/admin-display.php
@@ -30 +30 @@
+	    	// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 	    	<a class="nav-tab <?php if( $tab == $key ){ echo esc_attr( 'nav-tab-active' ); } ?>" href="<?php echo esc_url( admin_url() ); ?>/options-general.php?page=taxonomy-filters&tab=<?php echo esc_attr( $key ); ?>"><?php echo esc_html( $value ); ?></a>
```

---

```
======================================
Round Summary

Target:          beautiful-taxonomy-filters
Version:         2.4.6
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      echo '<style type="text/css">' . wp_strip_all_tags( $custom_css ) . '</style>'; 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
