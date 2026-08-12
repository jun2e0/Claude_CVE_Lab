# Vulnerability Scan Report — `simple-page-sidebars` v1.2.1

- Generated: 2026-08-12 02:46:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c6c4e6e6e6aea63366eaf027dbcd675e0dd36b9a26d59997464c7b1f15bc80a5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/admin.php:539` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -539 +539 @@
+						// FIX: esc_html( $messages[ $message_id ] )   /* or esc_attr / wp_kses_post depending on context */
 						echo $messages[ $message_id ];
```

### 🟠 XSS — `admin/views/edit-sidebar-screen.php:32` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/views/edit-sidebar-screen.php
+++ b/admin/views/edit-sidebar-screen.php
@@ -32 +32 @@
+					// FIX: esc_html( $messages[ $_REQUEST['message'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo $messages[ $_REQUEST['message'] ];
```

### 🔶 XSS — `admin/views/edit-sidebar-screen.php:32` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `admin/admin.php:468` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -468 +468 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( "UPDATE $wpdb->postmeta SET meta_value=%s WHERE meta_key='_sidebar_name' AND meta_value=%s", $new_name, $current_name ) );
```

---

```
======================================
Round Summary

Target:          simple-page-sidebars
Version:         1.2.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      echo $messages[ $message_id ];
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
