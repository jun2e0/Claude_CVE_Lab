# Vulnerability Scan Report — `wp-rss-aggregator` v5.2.1

- Generated: 2026-07-24 08:28:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ebf8633a644aa43b71aa2de14b1ad934a7eaa3a1440959c809083a42896fed92`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `v4/includes/admin-help.php:327` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/v4/includes/admin-help.php
+++ b/v4/includes/admin-help.php
@@ -327 +327 @@
+        // FIX: use an allowlist; validate_file($_GET['support-include-log']) and restrict to a known base dir
         if ($_GET['support-include-log'] === 'true') {
```

### 🟠 LFI — `v4/includes/admin-help.php:333` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/v4/includes/admin-help.php
+++ b/v4/includes/admin-help.php
@@ -333 +333 @@
+        // FIX: use an allowlist; validate_file($_GET['support-include-sys']) and restrict to a known base dir
         if ($_GET['support-include-sys'] === 'true') {
```

### 🟠 XSS — `v4/includes/v5-notices.php:324` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/v4/includes/v5-notices.php
+++ b/v4/includes/v5-notices.php
@@ -324 +324 @@
+	// FIX: esc_html( $hide_dismiss )   /* or esc_attr / wp_kses_post depending on context */
 	<div class="notice notice-error <?php echo !$hide_dismiss ? 'is-dismissible' : ''; ?> wpra-v4-eol-notice">
```

### 🟢 XSS — `v4/includes/legacy-feed-display.php:183` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/v4/includes/legacy-feed-display.php
+++ b/v4/includes/legacy-feed-display.php
@@ -183 +183 @@
+// FIX: esc_html( $sourceLinkText )   /* or esc_attr / wp_kses_post depending on context */
 echo $sourceLinkText;
```

### 🔵 LFI — `v4/src/Modules/ImportExportToolsModule.php:125` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/v4/src/Modules/ImportExportToolsModule.php
+++ b/v4/src/Modules/ImportExportToolsModule.php
@@ -125 +125 @@
+                    // FIX: use an allowlist; validate_file($rawContents) and restrict to a known base dir
                     $rawContents = file_get_contents($importFile['tmp_name']);
```

### ⚪ XSS — `v4/includes/admin-ajax-notice.php:1094` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v4/includes/admin-ajax-notice.php
+++ b/v4/includes/admin-ajax-notice.php
@@ -1094 +1094 @@
+                // FIX: esc_html( $helper )   /* or esc_attr / wp_kses_post depending on context */
                 <?= $helper->resolveValue($nonce) ?>
```

### 🟣 BROKEN_ACCESS_CONTROL — `v4/includes/admin-ajax-notice.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wprss_hide_admin_notification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wprss_hide_admin_notification() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `v4/includes/admin-ajax-notice.php:87` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wprss_dismiss_addon_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wprss_dismiss_addon_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `v4/src/Modules/FeedTemplatesModule.php:847` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wprss_render`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'wprss_render' -> serverSideRenderFeeds() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `v4/includes/v5-notices.php:207` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v4/includes/v5-notices.php
+++ b/v4/includes/v5-notices.php
@@ -207 +207 @@
+        // FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" class="wpra-v5-notice-nonce" value="<?php echo esc_attr( $nonce ); ?>" />
```

---

```
======================================
Round Summary

Target:          wp-rss-aggregator
Version:         5.2.1
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 1
Root Cause:      if ($_GET['support-include-log'] === 'true') {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
