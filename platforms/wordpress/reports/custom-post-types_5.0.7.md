# Vulnerability Scan Report — `custom-post-types` v5.0.7

- Generated: 2026-08-03 10:17:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bbe6837985e428fee86927fbc6a0e33ffd7dc71326896b85afb044284757db9a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/class-cpt-ui.php:165` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches printf with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/includes/class-cpt-ui.php
+++ b/includes/class-cpt-ui.php
@@ -165 +165 @@
+		// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 		printf( '<h1 style="padding: 0;">%s</h1>', $post->post_title ); //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟡 XSS — `includes/templates/page-tools.php:53` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/templates/page-tools.php
+++ b/includes/templates/page-tools.php
@@ -53 +53 @@
+// FIX: esc_html( $requested_page )   /* or esc_attr / wp_kses_post depending on context */
 <div class="cpt-tools-page-content page-<?php echo $requested_page; ?>">
```

---

```
======================================
Round Summary

Target:          custom-post-types
Version:         5.0.7
Finding:         xss via printf
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      printf( '<h1 style="padding: 0;">%s</h1>', $post->post_title ); //phpcs:ignore W
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
