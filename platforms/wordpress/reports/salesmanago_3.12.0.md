# Vulnerability Scan Report — `salesmanago` v3.12.0

- Generated: 2026-07-27 06:12:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cb6a11659bf5cd6bb827ec8326c485fe8c5d26b3b54e20ef764ca3ce9c323e00`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `src/Admin/View/leadoo.php:7` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches short_echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/src/Admin/View/leadoo.php
+++ b/src/Admin/View/leadoo.php
@@ -7 +7 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?= admin_url('admin.php?page=' . $_GET['page']) . '&action=discover';//pageInSmLink should be set before include this file ?>"
```

### 🟠 XSS — `src/Admin/View/leadoo.php:18` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches short_echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/src/Admin/View/leadoo.php
+++ b/src/Admin/View/leadoo.php
@@ -18 +18 @@
+                // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="<?= admin_url('admin.php?page=' . $_GET['page']); ?>" class="close-btn" aria-label="Dismiss">&times;</a>
```

### 🟠 XSS — `src/Admin/View/leadoo.php:60` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches short_echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/src/Admin/View/leadoo.php
+++ b/src/Admin/View/leadoo.php
@@ -60 +60 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <form method="post" action="<?= admin_url('admin.php?page=' . $_GET['page']) . '&success=1' ?>">
```

### ⚪ XSS — `src/Admin/View/leadoo.php:6` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/View/leadoo.php
+++ b/src/Admin/View/leadoo.php
@@ -6 +6 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <a href="?page=leadoo" class="nav-tab <?= ($_GET['page'] === 'leadoo' && !isset($_GET['action'])) ? 'nav-tab-active' : '' ?>">Leadoo AI</a>
```

### ⚪ LFI — `src/Admin/View/leadoo.php:7` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/View/leadoo.php
+++ b/src/Admin/View/leadoo.php
@@ -7 +7 @@
+        // FIX: use an allowlist; validate_file($_GET['page']) and restrict to a known base dir
         <a href="<?= admin_url('admin.php?page=' . $_GET['page']) . '&action=discover';//pageInSmLink should be set before include this file ?>"
```

### ⚪ XSS — `src/Admin/View/leadoo.php:8` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/View/leadoo.php
+++ b/src/Admin/View/leadoo.php
@@ -8 +8 @@
+           // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
            class="nav-tab <?= ($_GET['page'] === 'leadoo' && $_GET['action'] === 'discover') ? 'nav-tab-active' : '' ?>">
```

---

```
======================================
Round Summary

Target:          salesmanago
Version:         3.12.0
Finding:         xss via short_echo
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      <a href="<?= admin_url('admin.php?page=' . $_GET['page']) . '&action=discover';/
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
