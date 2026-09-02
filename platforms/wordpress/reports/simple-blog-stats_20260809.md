# Vulnerability Scan Report — `simple-blog-stats` v20260809

- Generated: 2026-09-02 01:14:47Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3817dc34bf0743b1fae18cbb65765fab469521355f8d2a4b0fad6de0b7f40fa5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### ⚪ XSS — `simple-blog-stats.php:1493` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/simple-blog-stats.php
+++ b/simple-blog-stats.php
@@ -1493 +1493 @@
+						// FIX: esc_html( $_GET["settings-updated"] )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="toggle<?php if (isset($_GET["settings-updated"])) { echo ' default-hidden'; } ?>">
```

### ⚪ XSS — `simple-blog-stats.php:1514` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/simple-blog-stats.php
+++ b/simple-blog-stats.php
@@ -1514 +1514 @@
+						// FIX: esc_html( $_GET["settings-updated"] )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="toggle<?php if (!isset($_GET["settings-updated"])) { echo ' default-hidden'; } ?>">
```

### ⚪ XSS — `simple-blog-stats.php:1972` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/simple-blog-stats.php
+++ b/simple-blog-stats.php
@@ -1972 +1972 @@
+						// FIX: esc_html( $_GET["settings-updated"] )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="toggle<?php if (isset($_GET["settings-updated"])) { echo ' default-hidden'; } ?>">
```

---

```
======================================
Round Summary

Target:          simple-blog-stats
Version:         20260809
Finding:         xss via echo
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      <div class="toggle<?php if (isset($_GET["settings-updated"])) { echo ' default-h
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
