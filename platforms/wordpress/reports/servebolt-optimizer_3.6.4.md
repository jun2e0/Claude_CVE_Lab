# Vulnerability Scan Report — `servebolt-optimizer` v3.6.4

- Generated: 2026-07-17 13:45:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b67bedd9d5e215b8ca859f750ffa7f24b760748cc3b0650df5bd7ba0b74f471d`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `src/Servebolt/Views/accelerated-domains/prefetching/settings-form.php:8` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/src/Servebolt/Views/accelerated-domains/prefetching/settings-form.php
+++ b/src/Servebolt/Views/accelerated-domains/prefetching/settings-form.php
@@ -8 +8 @@
+// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 <form method="post" autocomplete="off" action="options.php" id="sb-prefetching" data-did-manual-generation="<?php echo array_key_exists('manual-prefetch-success', $_GET); ?>">
```

### ⚪ LFI — `src/Servebolt/Compatibility/YoastPremium/RedirectCachePurge.php:35` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Servebolt/Compatibility/YoastPremium/RedirectCachePurge.php
+++ b/src/Servebolt/Compatibility/YoastPremium/RedirectCachePurge.php
@@ -35 +35 @@
+        // FIX: use an allowlist; validate_file($inputData) and restrict to a known base dir
         if ($inputData = file_get_contents('php://input')) {
```

## Cross-verified false positives

### ⚫ XSS — `src/Servebolt/Views/log-viewer/log-viewer.php:128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Servebolt/Views/log-viewer/log-viewer.php
+++ b/src/Servebolt/Views/log-viewer/log-viewer.php
@@ -128 +128 @@
+                    // FIX: esc_html( $badgeToggleUrl )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="<?php echo esc_url($badgeToggleUrl); ?>"><?php echo esc_html(__('Show', 'servebolt-wp')); ?></a>
```

### ⚫ XSS — `src/Servebolt/Views/log-viewer/log-viewer.php:209` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Servebolt/Views/log-viewer/log-viewer.php
+++ b/src/Servebolt/Views/log-viewer/log-viewer.php
@@ -209 +209 @@
+                            // FIX: esc_html( $toggleUrl )   /* or esc_attr / wp_kses_post depending on context */
                             <a href="<?php echo esc_url($toggleUrl); ?>" class="button button-secondary">
```

---

```
======================================
Round Summary

Target:          servebolt-optimizer
Version:         3.6.4
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      <form method="post" autocomplete="off" action="options.php" id="sb-prefetching" 
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
