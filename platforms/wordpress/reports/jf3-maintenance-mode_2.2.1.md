# Vulnerability Scan Report — `jf3-maintenance-mode` v2.2.1

- Generated: 2026-07-27 09:38:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9df5fd4814129545228d3dd6e9475f5043ae2ffe067af45f007a2c95144e4836`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `wpjf3_maintenance_redirect.php:229` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/wpjf3_maintenance_redirect.php
+++ b/wpjf3_maintenance_redirect.php
@@ -229 +229 @@
+					// FIX: strip CR/LF and sanitize before header( $_GET['wpjf3_mr_temp_access_key'] )
 					setcookie( 'wpjf3_mr_access_key', $_GET['wpjf3_mr_temp_access_key'], $wpjf3_mr_cookie_time, '/' );
```

### 🟠 XSS — `wpjf3_maintenance_redirect.php:1248` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wpjf3_maintenance_redirect.php
+++ b/wpjf3_maintenance_redirect.php
@@ -1248 +1248 @@
+				// FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
 				<form method="post" action="<?php echo $_SERVER["REQUEST_URI"]; ?>" onsubmit="return wpjf3_mr_validate_form();">
```

## Cross-verified false positives

### ⚫ SQLI — `wpjf3_maintenance_redirect.php:381` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wpjf3_maintenance_redirect.php
+++ b/wpjf3_maintenance_redirect.php
@@ -381 +381 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $rs )   /* never interpolate raw */
 $rs         = $wpdb->query( $sql );
```

### ⚫ SQLI — `wpjf3_maintenance_redirect.php:343` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/wpjf3_maintenance_redirect.php
+++ b/wpjf3_maintenance_redirect.php
@@ -343 +343 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $rs )   /* never interpolate raw */
 $rs        = $wpdb->query( $sql );
```

### ⚫ SQLI — `wpjf3_maintenance_redirect.php:407` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/wpjf3_maintenance_redirect.php
+++ b/wpjf3_maintenance_redirect.php
@@ -407 +407 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $rs )   /* never interpolate raw */
 $rs        = $wpdb->query( $sql );
```

### ⚫ XSS — `wpjf3_maintenance_redirect.php:346` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpjf3_maintenance_redirect.php
+++ b/wpjf3_maintenance_redirect.php
@@ -346 +346 @@
+				// FIX: esc_html( $ip_id )   /* or esc_attr / wp_kses_post depending on context */
 				echo 'SUCCESS' . '|' . esc_html( $ip_id ) . '|' . $ip_active;
```

### ⚫ XSS — `wpjf3_maintenance_redirect.php:410` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpjf3_maintenance_redirect.php
+++ b/wpjf3_maintenance_redirect.php
@@ -410 +410 @@
+				// FIX: esc_html( $ak_id )   /* or esc_attr / wp_kses_post depending on context */
 				echo 'SUCCESS' . '|' . esc_html( $ak_id ) . '|' . $ak_active;
```

---

```
======================================
Round Summary

Target:          jf3-maintenance-mode
Version:         2.2.1
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 5
Root Cause:      setcookie( 'wpjf3_mr_access_key', $_GET['wpjf3_mr_temp_access_key'], $wpjf3_mr_c
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
