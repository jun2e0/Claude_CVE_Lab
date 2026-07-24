# Vulnerability Scan Report — `wp-useronline` v2.88.9

- Generated: 2026-07-24 04:20:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2090b22090a6f69d63b392ba900196e2fb5c843006e44f282201539b55250f76`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `template-tags.php:55` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $page_url)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/template-tags.php
+++ b/template-tags.php
@@ -55 +55 @@
+	// FIX: esc_html( $page_url )   /* or esc_attr / wp_kses_post depending on context */
 	echo get_users_browsing_page( $page_url );
```

### 🟠 SQLI — `template-tags.php:125` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [interprocedural (param $page_url)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/template-tags.php
+++ b/template-tags.php
@@ -125 +125 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $cache[$type . $page_url] )   /* never interpolate raw */
 			self::$cache[$type . $page_url] = $wpdb->get_results( "SELECT * FROM $wpdb->useronline $where ORDER BY timestamp DESC" );
```

## Cross-verified false positives

### ⚫ SQLI — `core.php:133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core.php
+++ b/core.php
@@ -133 +133 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $wpdb->prepare( "DELETE FROM $wpdb->useronline WHERE (user_id <> 0 AND user_id = %d) OR (user_id = 0 AND user_agent = %s AND user_ip = %s) OR (timestamp < DATE_SUB(%s, INTERVAL %d SECOND))", $user_id, $user_agent, $user_ip, $timestamp, self::$options->timeout ) );
```

---

```
======================================
Round Summary

Target:          wp-useronline
Version:         2.88.9
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      echo get_users_browsing_page( $page_url );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
