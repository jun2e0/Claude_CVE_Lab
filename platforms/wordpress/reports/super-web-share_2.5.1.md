# Vulnerability Scan Report — `super-web-share` v2.5.1

- Generated: 2026-07-27 07:17:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `13e9b251c71f4baad4d59aa4e4fe0da7add7f7b420e4f75d530e550046b2ec07`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `admin/partials/super-web-share-admin-display.php:621` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/super-web-share-admin-display.php
+++ b/admin/partials/super-web-share-admin-display.php
@@ -621 +621 @@
+							// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 							<a href="?page=<?php echo esc_attr( $page ); ?>" class="nav-tab <?php echo $active_tab === $page ? 'nav-tab-active' : ''; ?>"><?php echo esc_attr( $name ); ?></a>
```

---

```
======================================
Round Summary

Target:          super-web-share
Version:         2.5.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
