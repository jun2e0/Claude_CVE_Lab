# Vulnerability Scan Report — `change-username` v1.0.3

- Generated: 2026-07-26 13:39:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4e9b8fef9f811d6fe003fb1a970fafc343955f80f8c5d0f88bba8cea56415c9e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ SQLI — `src/functions.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/functions.php
+++ b/src/functions.php
@@ -113 +113 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
     $wpdb->query($wpdb->prepare("UPDATE $wpdb->users SET user_login = %s WHERE user_login = %s", $new_username, $old_username));
```

### ⚫ SQLI — `src/functions.php:116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/functions.php
+++ b/src/functions.php
@@ -116 +116 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
     $wpdb->query($wpdb->prepare("UPDATE $wpdb->users SET user_nicename = %s WHERE user_login = %s AND user_nicename = %s", $new_username, $new_username, $old_username));
```

### ⚫ SQLI — `src/functions.php:119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/functions.php
+++ b/src/functions.php
@@ -119 +119 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
     $wpdb->query($wpdb->prepare("UPDATE $wpdb->users SET display_name = %s WHERE user_login = %s AND display_name = %s", $new_username, $new_username, $old_username));
```

---

```
======================================
Round Summary

Target:          change-username
Version:         1.0.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
