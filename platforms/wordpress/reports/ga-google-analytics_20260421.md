# Vulnerability Scan Report — `ga-google-analytics` v20260421

- Generated: 2026-07-31 07:19:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1a0a23b957a097216f1a8b188a29a29278be07ce72fa0fd5c1b008888c08db57`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 3 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### ⚪ XSS — `inc/settings-display.php:23` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/settings-display.php
+++ b/inc/settings-display.php
@@ -23 +23 @@
+					// FIX: esc_html( $_GET['settings-updated'] )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="toggle<?php if (isset($_GET['settings-updated'])) echo ' default-hidden'; ?>">
```

### ⚪ XSS — `inc/settings-display.php:103` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/settings-display.php
+++ b/inc/settings-display.php
@@ -103 +103 @@
+					// FIX: esc_html( $_GET['settings-updated'] )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="toggle<?php if (!isset($_GET['settings-updated'])) echo ' default-hidden'; ?>">
```

### ⚪ XSS — `inc/settings-display.php:263` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/settings-display.php
+++ b/inc/settings-display.php
@@ -263 +263 @@
+					// FIX: esc_html( $_GET['settings-updated'] )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="toggle<?php if (isset($_GET['settings-updated'])) echo ' default-hidden'; ?>">
```

---

```
======================================
Round Summary

Target:          ga-google-analytics
Version:         20260421
Finding:         xss via echo
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      <div class="toggle<?php if (isset($_GET['settings-updated'])) echo ' default-hid
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
