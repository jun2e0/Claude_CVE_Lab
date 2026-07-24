# Vulnerability Scan Report — `xo-security` v3.11.0

- Generated: 2026-07-24 08:13:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `73d24d694abdc3123a25265dac82d8ff50f36fc240fc5f3269ce15f1f8ab9c29`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🔵 SQLI — `inc/class-xo-login-log-list-table.php:323` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/class-xo-login-log-list-table.php
+++ b/inc/class-xo-login-log-list-table.php
@@ -323 +323 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( "DELETE FROM {$wpdb->prefix}xo_security_loginlog WHERE id IN ($ids);" );
```

## Cross-verified false positives

### ⚫ SQLI — `inc/class-xo-login-log-list-table.php:326` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-xo-login-log-list-table.php
+++ b/inc/class-xo-login-log-list-table.php
@@ -326 +326 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->prefix}xo_security_loginlog WHERE id IN ($ids) AND user_name = %s;", $current_user->user_login ) );
```

### ⚫ XSS — `inc/class-xo-security-admin.php:1012` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-xo-security-admin.php
+++ b/inc/class-xo-security-admin.php
@@ -1012 +1012 @@
+		// FIX: esc_html( $xreal_ip )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<span class="ip-mode-text">' . esc_html__( 'HTTP_X_REAL_IP', 'xo-security' ) . '</span><code>' . esc_html( $xreal_ip ) . "</code></label><br />\n";
```

### ⚫ XSS — `inc/class-xo-security-admin.php:1018` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-xo-security-admin.php
+++ b/inc/class-xo-security-admin.php
@@ -1018 +1018 @@
+		// FIX: esc_html( $xforwarded_ips[0] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<span class="ip-mode-text">' . esc_html__( 'X_FORWARDED_FOR: Client', 'xo-security' ) . '</span><code>' . esc_html( $xforwarded_ips[0] ) . "</code></label><br />\n";
```

### ⚫ XSS — `inc/class-xo-security-admin.php:1021` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-xo-security-admin.php
+++ b/inc/class-xo-security-admin.php
@@ -1021 +1021 @@
+		// FIX: esc_html( $xforwarded_ips[1] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<span class="ip-mode-text">' . esc_html__( 'X_FORWARDED_FOR: Proxy1', 'xo-security' ) . '</span><code>' . esc_html( $xforwarded_ips[1] ) . "</code></label><br />\n";
```

### ⚫ XSS — `inc/class-xo-security-admin.php:1024` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-xo-security-admin.php
+++ b/inc/class-xo-security-admin.php
@@ -1024 +1024 @@
+		// FIX: esc_html( $xforwarded_ips[2] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<span class="ip-mode-text">' . esc_html__( 'X_FORWARDED_FOR: Proxy2', 'xo-security' ) . '</span><code>' . esc_html( $xforwarded_ips[2] ) . "</code></label><br />\n";
```

### ⚫ XSS — `inc/class-xo-security-admin.php:1027` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-xo-security-admin.php
+++ b/inc/class-xo-security-admin.php
@@ -1027 +1027 @@
+		// FIX: esc_html( $client_ip )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<span class="ip-mode-text">' . esc_html__( 'HTTP_CLIENT_IP', 'xo-security' ) . '</span><code>' . esc_html( $client_ip ) . "</code></label><br />\n";
```

---

```
======================================
Round Summary

Target:          xo-security
Version:         3.11.0
Finding:         sqli via wpdb->query
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 6
Root Cause:      $wpdb->query( "DELETE FROM {$wpdb->prefix}xo_security_loginlog WHERE id IN ($ids
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
