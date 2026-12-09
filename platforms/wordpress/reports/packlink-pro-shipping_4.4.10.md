# Vulnerability Scan Report — `packlink-pro-shipping` v4.4.10

- Generated: 2026-12-09 10:56:40Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8799e34329204e8f9794ac624c575bdcb478aaf833ba01ee8876fcfd3ee3f09c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 3 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 4 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `Controllers/class-packlink-order-overview-controller.php:793` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/Controllers/class-packlink-order-overview-controller.php
+++ b/Controllers/class-packlink-order-overview-controller.php
@@ -793 +793 @@
+		// FIX: strip CR/LF and sanitize before header( $token )
 		setcookie( 'packlink_download_token', $token, time() + 3600, '/' );
```

### 🟢 OPEN_REDIRECT — `Controllers/class-packlink-order-overview-controller.php:322` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/Controllers/class-packlink-order-overview-controller.php
+++ b/Controllers/class-packlink-order-overview-controller.php
@@ -322 +322 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $links[0], home_url() ) )
 header( 'Location: ' . $links[0], 302 );
```

### 🟢 HEADER_INJECTION — `Controllers/class-packlink-order-overview-controller.php:322` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/Controllers/class-packlink-order-overview-controller.php
+++ b/Controllers/class-packlink-order-overview-controller.php
@@ -322 +322 @@
+// FIX: strip CR/LF and sanitize before header( $links[0] )
 header( 'Location: ' . $links[0], 302 );
```

### 🔶 XSS — `resources/views/error-message.php:13` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=packlink-pro-error-messages)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `resources/views/notice-message.php:13` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=packlink-pro-messages)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `resources/views/success-message.php:13` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=packlink-pro-success-messages)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `Controllers/class-packlink-base-controller.php:154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/Controllers/class-packlink-base-controller.php
+++ b/Controllers/class-packlink-base-controller.php
@@ -154 +154 @@
+		// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 		return file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          packlink-pro-shipping
Version:         4.4.10
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 1
Root Cause:      setcookie( 'packlink_download_token', $token, time() + 3600, '/' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
