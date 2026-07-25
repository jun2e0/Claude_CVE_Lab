# Vulnerability Scan Report — `woo-rfq-for-woocommerce` v2.4.14

- Generated: 2026-07-25 12:12:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `980d12622da82d151eea21121546874fc93374b44e9b7f92bcd84fadf5d813e3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `woo-rfq-includes/woo-rfq-functions.php:1909` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gplswoo_get_submit_order_label`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax gplswoo_get_submit_order_label() writes state with no capability/ownership check (guards=['logged_in']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `woo-rfq-includes/woo-rfq-functions.php:632` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woo-rfq-includes/woo-rfq-functions.php
+++ b/woo-rfq-includes/woo-rfq-functions.php
@@ -632 +632 @@
+                    // FIX: esc_html( $data['key'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo esc_html($data['key']) . ': ' . wp_kses_post($data['display']) . "\n";
```

### ⚫ XSS — `woo-rfq-includes/woo-rfq-functions.php:707` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woo-rfq-includes/woo-rfq-functions.php
+++ b/woo-rfq-includes/woo-rfq-functions.php
@@ -707 +707 @@
+                    // FIX: esc_html( $data['key'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo esc_html($data['key']) . ': ' . ($data['display']) . "\n";
```

### ⚫ SQLI — `woo-rfq-includes/woo-rfq-functions.php:1926` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woo-rfq-includes/woo-rfq-functions.php
+++ b/woo-rfq-includes/woo-rfq-functions.php
@@ -1926 +1926 @@
-    $result = $wpdb->query($wpdb->prepare("INSERT INTO 
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
+    $result = $wpdb->query($wpdb->prepare("INSERT INTO
```

### ⚫ SQLI — `woo-rfq-includes/woo-rfq-functions.php:1996` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woo-rfq-includes/woo-rfq-functions.php
+++ b/woo-rfq-includes/woo-rfq-functions.php
@@ -1996 +1996 @@
-    $result = $wpdb->query($wpdb->prepare("delete FROM 
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
+    $result = $wpdb->query($wpdb->prepare("delete FROM
```

### ⚫ SQLI — `woo-rfq-includes/woo-rfq-functions.php:2011` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woo-rfq-includes/woo-rfq-functions.php
+++ b/woo-rfq-includes/woo-rfq-functions.php
@@ -2011 +2011 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
     $result = $wpdb->query($wpdb->prepare("delete FROM {$wpdb->base_prefix}npxyzfavs
```

### ⚫ SQLI — `woo-rfq-includes/woo-rfq-functions.php:2026` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woo-rfq-includes/woo-rfq-functions.php
+++ b/woo-rfq-includes/woo-rfq-functions.php
@@ -2026 +2026 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
     $result = $wpdb->query($wpdb->prepare("delete
```

### ⚫ SQLI — `woo-rfq-includes/woo-rfq-functions.php:2042` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woo-rfq-includes/woo-rfq-functions.php
+++ b/woo-rfq-includes/woo-rfq-functions.php
@@ -2042 +2042 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
     $result = $wpdb->query($wpdb->prepare("delete
```

---

```
======================================
Round Summary

Target:          woo-rfq-for-woocommerce
Version:         2.4.14
Finding:         broken_access_control via authed-ajax:gplswoo_get_submit_order_label
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 7
Root Cause:      wp_ajax_gplswoo_get_submit_order_label -> gplswoo_get_submit_order_label()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
