# Vulnerability Scan Report — `packlink-pro-shipping` v4.2.2

- Generated: 2026-07-27 02:43:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `168c7beb3182fe2b5dea53a1251f3a76fb05aa5f4a6e07c46a87da6c49dd9759`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `Controllers/class-packlink-order-overview-controller.php:720` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/Controllers/class-packlink-order-overview-controller.php
+++ b/Controllers/class-packlink-order-overview-controller.php
@@ -720 +720 @@
+		// FIX: strip CR/LF and sanitize before header( $token )
 		setcookie( 'packlink_download_token', $token, time() + 3600, '/' );
```

### 🟢 OPEN_REDIRECT — `Controllers/class-packlink-order-overview-controller.php:330` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/Controllers/class-packlink-order-overview-controller.php
+++ b/Controllers/class-packlink-order-overview-controller.php
@@ -330 +330 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $links[0], home_url() ) )
 header( 'Location: ' . $links[0], 302 );
```

### 🟢 HEADER_INJECTION — `Controllers/class-packlink-order-overview-controller.php:330` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/Controllers/class-packlink-order-overview-controller.php
+++ b/Controllers/class-packlink-order-overview-controller.php
@@ -330 +330 @@
+// FIX: strip CR/LF and sanitize before header( $links[0] )
 header( 'Location: ' . $links[0], 302 );
```

## Cross-verified false positives

### ⚫ LFI — `Controllers/class-packlink-base-controller.php:153` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/Controllers/class-packlink-base-controller.php
+++ b/Controllers/class-packlink-base-controller.php
@@ -153 +153 @@
+		// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 		return file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          packlink-pro-shipping
Version:         4.2.2
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      setcookie( 'packlink_download_token', $token, time() + 3600, '/' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
