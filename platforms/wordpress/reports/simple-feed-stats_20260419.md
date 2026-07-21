# Vulnerability Scan Report — `simple-feed-stats` v20260419

- Generated: 2026-07-17 16:12:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `af428b240c1a158ea233c7f76833d8d22976c69a18818229ccb7e8d21be4b3d5`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 5 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 XSS — `sfs-admin.php:626` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sfs-admin.php
+++ b/sfs-admin.php
@@ -626 +626 @@
+					// FIX: esc_html( $_GET['settings-updated'] )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="toggle sfs-overview<?php if (isset($_GET['settings-updated']) || isset($_GET['cache']) || isset($_GET['filter']) || isset($_GET['jump']) || isset($_GET['reset']) || isset($_GET['p'])) echo ' default-hidden'; ?>">
```

### 🔵 XSS — `sfs-admin.php:734` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sfs-admin.php
+++ b/sfs-admin.php
@@ -734 +734 @@
+					// FIX: esc_html( $_GET['filter'] )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="toggle<?php if (!isset($_GET['filter']) && !isset($_GET['jump']) && !isset($_GET['p'])) echo ' default-hidden'; ?>">
```

### 🔵 XSS — `sfs-admin.php:811` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sfs-admin.php
+++ b/sfs-admin.php
@@ -811 +811 @@
+					// FIX: esc_html( $_GET['cache'] )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="toggle<?php if (!isset($_GET['cache']) && !isset($_GET['reset']) && !isset($_GET['settings-updated'])) echo ' default-hidden'; ?>">
```

### 🔵 XSS — `sfs-admin.php:1098` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/sfs-admin.php
+++ b/sfs-admin.php
@@ -1098 +1098 @@
+							// FIX: esc_html( $agent )   /* or esc_attr / wp_kses_post depending on context */
 							<li class="mm-ua"><?php esc_html_e('User Agent:', 'simple-feed-stats'); ?> <span class="mm-code"><?php echo sfs_clean($agent); ?></span></li>
```

### 🔵 XSS — `sfs-admin.php:1180` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sfs-admin.php
+++ b/sfs-admin.php
@@ -1180 +1180 @@
+					// FIX: esc_html( $_GET['settings-updated'] )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="toggle toggle-support<?php if (isset($_GET['settings-updated']) || isset($_GET['cache']) || isset($_GET['filter']) || isset($_GET['jump']) || isset($_GET['reset']) || isset($_GET['p'])) echo ' default-hidden'; ?>">
```

## Cross-verified false positives

### ⚫ SQLI — `sfs-admin.php:467` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sfs-admin.php
+++ b/sfs-admin.php
@@ -467 +467 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $sql )   /* never interpolate raw */
 			$sql = $wpdb->get_results($wpdb->prepare("SELECT * FROM ". $wpdb->prefix ."simple_feed_stats ORDER BY $filter ASC LIMIT %d, %d", $offset, $numresults)); // bug? can't use %s for $filter
```

### ⚫ XSS — `sfs-admin.php:738` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sfs-admin.php
+++ b/sfs-admin.php
@@ -738 +738 @@
-							<?php esc_html_e('Subscriber info filtered by', 'simple-feed-stats'); ?> <strong><?php echo sanitize_text_field($filter); ?></strong> 
+							// FIX: esc_html( $filter )   /* or esc_attr / wp_kses_post depending on context */
+							<?php esc_html_e('Subscriber info filtered by', 'simple-feed-stats'); ?> <strong><?php echo sanitize_text_field($filter); ?></strong>
```

---

```
======================================
Round Summary

Target:          simple-feed-stats
Version:         20260419
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      5  FalsePositives(x-verified): 2
Root Cause:      <div class="toggle sfs-overview<?php if (isset($_GET['settings-updated']) || iss
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
