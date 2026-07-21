# Vulnerability Scan Report — `apocalypse-meow` v23.1.0

- Generated: 2026-07-18 03:52:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `89b927722853a8a59f829622f78a7963d16c8e64f07b9d18851a9971b0bc7043`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `lib/blobfolio/wp/meow/ajax.php:315` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/blobfolio/wp/meow/ajax.php
+++ b/lib/blobfolio/wp/meow/ajax.php
@@ -315 +315 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $dbResult )   /* never interpolate raw */
 $dbResult = $wpdb->get_results("
```

### 🟡 SQLI — `lib/blobfolio/wp/meow/ajax.php:926` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/blobfolio/wp/meow/ajax.php
+++ b/lib/blobfolio/wp/meow/ajax.php
@@ -926 +926 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $dbResult )   /* never interpolate raw */
 $dbResult = $wpdb->get_results("
```

## Cross-verified false positives

### ⚫ SQLI — `lib/blobfolio/wp/meow/ajax.php:306` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/blobfolio/wp/meow/ajax.php
+++ b/lib/blobfolio/wp/meow/ajax.php
@@ -306 +306 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $out['data'] )   /* never interpolate raw */
 		$out['data']['total'] = (int) $wpdb->get_var("SELECT COUNT(*) FROM `{$wpdb->prefix}meow2_log` WHERE $conds");
```

### ⚫ SQLI — `lib/blobfolio/wp/meow/ajax.php:958` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/blobfolio/wp/meow/ajax.php
+++ b/lib/blobfolio/wp/meow/ajax.php
@@ -958 +958 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $out['data'] )   /* never interpolate raw */
 				$out['data']['remaining'] = (int) $wpdb->get_var("SELECT COUNT(*) FROM `{$wpdb->users}` WHERE `ID` > {$out['data']['last']}");
```

---

```
======================================
Round Summary

Target:          apocalypse-meow
Version:         23.1.0
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      $dbResult = $wpdb->get_results("
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
