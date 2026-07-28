# Vulnerability Scan Report — `simple-ajax-chat` v20260717

- Generated: 2026-07-28 05:21:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7b4a1c8a8b518ef7274516ac15fbb1cb02482d5274ccb7c0fde87f2febfc7e7a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 XSS — `simple-ajax-chat-admin.php:1202` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/simple-ajax-chat-admin.php
+++ b/simple-ajax-chat-admin.php
@@ -1202 +1202 @@
+					// FIX: esc_html( $sac_options_update )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="toggle<?php if ($sac_options_update) echo ' default-hidden'; ?>">
```

### 🔵 SQLI — `simple-ajax-chat.php:194` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/simple-ajax-chat.php
+++ b/simple-ajax-chat.php
@@ -194 +194 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $query )   /* never interpolate raw */
 			$query = $wpdb->get_results("SELECT * FROM ". $table_prefix ."ajax_chat WHERE id > ". $sac_lastID ." ORDER BY id DESC", ARRAY_A);
```

### ⚪ XSS — `simple-ajax-chat-admin.php:719` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/simple-ajax-chat-admin.php
+++ b/simple-ajax-chat-admin.php
@@ -719 +719 @@
+						// FIX: esc_html( $sac_options_update )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="toggle<?php if (!$sac_options_update) echo ' default-hidden'; ?>">
```

### ⚪ XSS — `simple-ajax-chat-admin.php:1052` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/simple-ajax-chat-admin.php
+++ b/simple-ajax-chat-admin.php
@@ -1052 +1052 @@
+					// FIX: esc_html( $sac_options_update )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="toggle<?php if (!$sac_options_update) echo ' default-hidden'; ?>">
```

## Cross-verified false positives

### ⚫ SQLI — `simple-ajax-chat.php:242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-ajax-chat.php
+++ b/simple-ajax-chat.php
@@ -242 +242 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query($wpdb->prepare("UPDATE ". $table_prefix ."ajax_chat SET text = %s WHERE id = %d", $comment_text, $comment_id));
```

### ⚫ SQLI — `simple-ajax-chat.php:271` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-ajax-chat.php
+++ b/simple-ajax-chat.php
@@ -271 +271 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query($wpdb->prepare("DELETE FROM ". $table_prefix ."ajax_chat WHERE id = %d", $comment_id));
```

---

```
======================================
Round Summary

Target:          simple-ajax-chat
Version:         20260717
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 2
Root Cause:      <div class="toggle<?php if ($sac_options_update) echo ' default-hidden'; ?>">
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
