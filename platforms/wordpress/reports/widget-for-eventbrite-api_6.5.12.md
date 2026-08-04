# Vulnerability Scan Report — `widget-for-eventbrite-api` v6.5.12

- Generated: 2026-08-04 11:57:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d57e8851515725f2a79bab4a62e8654e9e31e7a1a32cb835b68d1231e8dfcc35`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/widgets/elementor/class-eventbrite-widget-elementor-helpers.php:657` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/widgets/elementor/class-eventbrite-widget-elementor-helpers.php
+++ b/includes/widgets/elementor/class-eventbrite-widget-elementor-helpers.php
@@ -657 +657 @@
+// FIX: esc_html( $style_set )   /* or esc_attr / wp_kses_post depending on context */
 echo do_shortcode( '[wfea style="' . $style_set . '" ' . $shortcode_atts . ']' );
```

---

```
======================================
Round Summary

Target:          widget-for-eventbrite-api
Version:         6.5.12
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo do_shortcode( '[wfea style="' . $style_set . '" ' . $shortcode_atts . ']' )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
