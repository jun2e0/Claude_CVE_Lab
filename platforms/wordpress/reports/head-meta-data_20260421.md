# Vulnerability Scan Report — `head-meta-data` v20260421

- Generated: 2026-07-28 04:22:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `24f42cd34a550d8493384f22d668bacd31dbde60fb8dd1b82a2eda2fce0327e5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### ⚪ XSS — `head-meta-data.php:820` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/head-meta-data.php
+++ b/head-meta-data.php
@@ -820 +820 @@
+						// FIX: esc_html( $_GET["settings-updated"] )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="toggle<?php if (isset($_GET["settings-updated"])) { echo ' default-hidden'; } ?>">
```

### ⚪ XSS — `head-meta-data.php:850` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/head-meta-data.php
+++ b/head-meta-data.php
@@ -850 +850 @@
+						// FIX: esc_html( $_GET["settings-updated"] )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="toggle<?php if (!isset($_GET["settings-updated"])) { echo ' default-hidden'; } ?>">
```

---

```
======================================
Round Summary

Target:          head-meta-data
Version:         20260421
Finding:         xss via echo
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <div class="toggle<?php if (isset($_GET["settings-updated"])) { echo ' default-h
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
