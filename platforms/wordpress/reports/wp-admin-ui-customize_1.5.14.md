# Vulnerability Scan Report — `wp-admin-ui-customize` v1.5.14

- Generated: 2026-08-03 03:02:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `92e7447045d037ae29c3158a4ec5d16e0778a6639626b64cbdf939f5a9198f36`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 13 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `wp-admin-ui-customize.php:1720` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-admin-ui-customize.php
+++ b/wp-admin-ui-customize.php
@@ -1720 +1720 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $Record , $Update , false );
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `wp-admin-ui-customize.php:1408` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-admin-ui-customize.php
+++ b/wp-admin-ui-customize.php
@@ -1408 +1408 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
 			wp_redirect( esc_url_raw( add_query_arg( $this->MsgQ , 'delete' , stripslashes( $_POST["_wp_http_referer"] ) ) ) );
```

### ⚫ OPEN_REDIRECT — `wp-admin-ui-customize.php:1421` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-admin-ui-customize.php
+++ b/wp-admin-ui-customize.php
@@ -1421 +1421 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
 			wp_redirect( esc_url_raw( add_query_arg( $this->MsgQ , 'delete' , stripslashes( $_POST["_wp_http_referer"] ) ) ) );
```

### ⚫ OPEN_REDIRECT — `wp-admin-ui-customize.php:1440` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-admin-ui-customize.php
+++ b/wp-admin-ui-customize.php
@@ -1440 +1440 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
 			wp_redirect( esc_url_raw( add_query_arg( $this->MsgQ , 'update' , stripslashes( $_POST["_wp_http_referer"] ) ) ) );
```

### ⚫ OPEN_REDIRECT — `wp-admin-ui-customize.php:1467` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-admin-ui-customize.php
+++ b/wp-admin-ui-customize.php
@@ -1467 +1467 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
 			wp_redirect( esc_url_raw( add_query_arg( $this->MsgQ , 'update' , stripslashes( $_POST["_wp_http_referer"] ) ) ) );
```

### ⚫ OPEN_REDIRECT — `wp-admin-ui-customize.php:1490` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-admin-ui-customize.php
+++ b/wp-admin-ui-customize.php
@@ -1490 +1490 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
 			wp_redirect( esc_url_raw( add_query_arg( $this->MsgQ , 'update' , stripslashes( $_POST["_wp_http_referer"] ) ) ) );
```

### ⚫ OPEN_REDIRECT — `wp-admin-ui-customize.php:1513` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-admin-ui-customize.php
+++ b/wp-admin-ui-customize.php
@@ -1513 +1513 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
 			wp_redirect( esc_url_raw( add_query_arg( $this->MsgQ , 'update' , stripslashes( $_POST["_wp_http_referer"] ) ) ) );
```

### ⚫ OPEN_REDIRECT — `wp-admin-ui-customize.php:1571` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-admin-ui-customize.php
+++ b/wp-admin-ui-customize.php
@@ -1571 +1571 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
 			wp_redirect( esc_url_raw( add_query_arg( $this->MsgQ , 'update' , stripslashes( $_POST["_wp_http_referer"] ) ) ) );
```

### ⚫ OPEN_REDIRECT — `wp-admin-ui-customize.php:1604` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-admin-ui-customize.php
+++ b/wp-admin-ui-customize.php
@@ -1604 +1604 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
 			wp_redirect( esc_url_raw( add_query_arg( $this->MsgQ , 'update' , stripslashes( $_POST["_wp_http_referer"] ) ) ) );
```

### ⚫ OPEN_REDIRECT — `wp-admin-ui-customize.php:1632` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-admin-ui-customize.php
+++ b/wp-admin-ui-customize.php
@@ -1632 +1632 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
 			wp_redirect( esc_url_raw( add_query_arg( $this->MsgQ , 'update' , stripslashes( $_POST["_wp_http_referer"] ) ) ) );
```

### ⚫ OPEN_REDIRECT — `wp-admin-ui-customize.php:1655` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-admin-ui-customize.php
+++ b/wp-admin-ui-customize.php
@@ -1655 +1655 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
 			wp_redirect( esc_url_raw( add_query_arg( $this->MsgQ , 'update' , stripslashes( $_POST["_wp_http_referer"] ) ) ) );
```

### ⚫ OPEN_REDIRECT — `wp-admin-ui-customize.php:1678` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-admin-ui-customize.php
+++ b/wp-admin-ui-customize.php
@@ -1678 +1678 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
 			wp_redirect( esc_url_raw( add_query_arg( $this->MsgQ , 'update' , stripslashes( $_POST["_wp_http_referer"] ) ) ) );
```

### ⚫ OPEN_REDIRECT — `wp-admin-ui-customize.php:1701` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-admin-ui-customize.php
+++ b/wp-admin-ui-customize.php
@@ -1701 +1701 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
 			wp_redirect( esc_url_raw( add_query_arg( $this->MsgQ , 'update' , stripslashes( $_POST["_wp_http_referer"] ) ) ) );
```

### ⚫ OPEN_REDIRECT — `wp-admin-ui-customize.php:1721` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-admin-ui-customize.php
+++ b/wp-admin-ui-customize.php
@@ -1721 +1721 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
 			wp_redirect( esc_url_raw( add_query_arg( $this->MsgQ , 'update' , stripslashes( $_POST["_wp_http_referer"] ) ) ) );
```

---

```
======================================
Round Summary

Target:          wp-admin-ui-customize
Version:         1.5.14
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 13
Root Cause:      update_option( $Record , $Update , false );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
