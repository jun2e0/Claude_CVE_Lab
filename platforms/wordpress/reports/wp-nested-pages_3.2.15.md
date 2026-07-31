# Vulnerability Scan Report — `wp-nested-pages` v3.2.15

- Generated: 2026-07-31 04:00:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fc5f398721255892f207a60e920f3ab8aa32bc9c18dc1eaedc36c1e6d4e8d3d2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `app/Redirects.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/app/Redirects.php
+++ b/app/Redirects.php
@@ -79 +79 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect, home_url() ) )
 wp_redirect($redirect);
```

### ⚫ XSS — `app/Views/partials/tool-list.php:192` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Views/partials/tool-list.php
+++ b/app/Views/partials/tool-list.php
@@ -192 +192 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="search" name="search_term" id="nestedpages-search" placeholder="<?php echo esc_attr($this->post_type->labels->search_items); ?>" <?php if ( $this->listing_repo->isSearch() ) echo ' value="' . esc_attr(sanitize_text_field($_GET['search'])) . '"'; ?>>
```

---

```
======================================
Round Summary

Target:          wp-nested-pages
Version:         3.2.15
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
