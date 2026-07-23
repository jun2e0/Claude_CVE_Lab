# Vulnerability Scan Report — `filter-everything` v1.9.4

- Generated: 2026-07-23 03:21:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `53fb02ef44d71d21654e273d5bef08f5db6aeac8478c5f6d5224119186824b52`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 OPEN_REDIRECT — `src/WpManager.php:173` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/WpManager.php
+++ b/src/WpManager.php
@@ -173 +173 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 wp_redirect( $redirect_url, 301 );
```

## Cross-verified false positives

### ⚫ XSS — `views/frontend/search.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/frontend/search.php
+++ b/views/frontend/search.php
@@ -35 +35 @@
+// FIX: esc_html( $url_manager )   /* or esc_attr / wp_kses_post depending on context */
 <form action="<?php echo esc_url( $url_manager->getFormActionOrFullPageUrl() ); ?>" role="search" method="GET" class="wpc-filter-search-form"><div class="wpc-search-field-wrapper wpc-search-field-wrapper-<?php echo $search_id; ?>"><span class="wpc-search-icon"></span><label for="srch" class="screen-reader-text"><?php esc_html_e( 'Search', 'filter-everything' ); ?></label><input type="text" class="wpc-search-field" placeholder="<?php echo $placeholder; ?>" value="<?php echo $search; ?>" name="srch"><span class="wpc-search-clear-icon-wrapper"><a class="wpc-search-clear-icon" href="<?php echo esc_url( $cancel_url ); ?>" title="<?php esc_html_e('Clear search', 'filter-everything' ) ?>">&#215;</a></span>
```

---

```
======================================
Round Summary

Target:          filter-everything
Version:         1.9.4
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_redirect( $redirect_url, 301 );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
