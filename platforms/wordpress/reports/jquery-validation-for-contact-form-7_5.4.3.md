# Vulnerability Scan Report — `jquery-validation-for-contact-form-7` v5.4.3

- Generated: 2026-07-27 02:03:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c7eac03a4df2d6819b2496b84e79ed17b7fd506b5830cf003dd230d739836dca`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/views/jvcf7_main.php:31` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/views/jvcf7_main.php
+++ b/includes/views/jvcf7_main.php
@@ -31 +31 @@
+                // FIX: use an allowlist; validate_file($jvcf7_tabs[$currentTab]) and restrict to a known base dir
                 <?php include(JVCF7_FILE_PATH.'includes/views/'.$jvcf7_tabs[$currentTab]['path']); ?>
```

### ⚪ XSS — `includes/views/jvcf7_main.php:23` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/views/jvcf7_main.php
+++ b/includes/views/jvcf7_main.php
@@ -23 +23 @@
+            // FIX: esc_html( $tabKey )   /* or esc_attr / wp_kses_post depending on context */
             <a href="?page=jvcf7&tab=<?php echo $tabKey; ?>" class="nav-tab <?php echo $currentTab == $tabKey?'nav-tab-active':''; ?>"><?php echo $tabData['name']; ?></a>
```

---

```
======================================
Round Summary

Target:          jquery-validation-for-contact-form-7
Version:         5.4.3
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <?php include(JVCF7_FILE_PATH.'includes/views/'.$jvcf7_tabs[$currentTab]['path']
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
