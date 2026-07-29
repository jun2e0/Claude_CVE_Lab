# Vulnerability Scan Report — `page-optimize` v0.6.3

- Generated: 2026-07-29 07:17:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e052a1cf2f86a3fa97c991b16da2da185c0e7551ab428d1a3bdbc18c71703d97`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 6 |

## Findings (candidates / confirmed)

### 🟠 XSS — `service.php:55` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/service.php
+++ b/service.php
@@ -55 +55 @@
+// FIX: esc_html( $cache_file )   /* or esc_attr / wp_kses_post depending on context */
 echo file_get_contents( $cache_file ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- We need to trust this unfortunately.
```

### 🟢 LFI — `service.php:41` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/service.php
+++ b/service.php
@@ -41 +41 @@
+// FIX: use an allowlist; validate_file($meta) and restrict to a known base dir
 $meta = json_decode( file_get_contents( $cache_file_meta ) );
```

### 🟢 LFI — `service.php:49` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/service.php
+++ b/service.php
@@ -49 +49 @@
+// FIX: use an allowlist; validate_file($etag) and restrict to a known base dir
 $etag = '"' . md5( file_get_contents( $cache_file ) ) . '"';
```

### 🟢 HEADER_INJECTION — `service.php:53` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/service.php
+++ b/service.php
@@ -53 +53 @@
+// FIX: strip CR/LF and sanitize before header( $etag )
 header( 'ETag: ' . $etag );
```

### 🟢 LFI — `service.php:55` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/service.php
+++ b/service.php
@@ -55 +55 @@
+// FIX: use an allowlist; validate_file($cache_file) and restrict to a known base dir
 echo file_get_contents( $cache_file ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- We need to trust this unfortunately.
```

### 🟢 PATH_TRAVERSAL — `service.php:74` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/service.php
+++ b/service.php
@@ -74 +74 @@
+// FIX: sanitize_file_name( basename( $cache_file ) ) + base-dir containment check
 file_put_contents( $cache_file, $content );
```

### 🟢 LFI — `service.php:185` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/service.php
+++ b/service.php
@@ -185 +185 @@
+// FIX: use an allowlist; validate_file($buf) and restrict to a known base dir
 $buf = file_get_contents( $fullpath );
```

---

```
======================================
Round Summary

Target:          page-optimize
Version:         0.6.3
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      echo file_get_contents( $cache_file ); // phpcs:ignore WordPress.Security.Escape
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
