# Vulnerability Scan Report — `bosa-elementor-for-woocommerce` v1.0.29

- Generated: 2026-07-29 00:03:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0cfc7affb6ee365c441ad38ab34d9e6c9004b62acbbe3efff57c3cedfb926f15`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `includes/plugin-info/plugin-info.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-info/plugin-info.php
+++ b/includes/plugin-info/plugin-info.php
@@ -117 +117 @@
+                        // FIX: esc_html( $tab_key )   /* or esc_attr / wp_kses_post depending on context */
                         echo '<a href="' . esc_url( admin_url( 'themes.php?page=bew-plugin-info' ) ) . '&tab=' . $tab_key . '" class="nav-tab ' . ( $current_tab == $tab_key ? 'nav-tab-active' : '' ) . '" role="tab" data-toggle="tab">';
```

---

```
======================================
Round Summary

Target:          bosa-elementor-for-woocommerce
Version:         1.0.29
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
