# Vulnerability Scan Report — `easy-optimizer` v2.5.3

- Generated: 2026-07-18 03:54:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `381e2c04a93ff7b2a9c251776d9fcb78e1f11f9ed8447d433ca25625256ce1ac`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🟡 LFI — `assets/advanced-cache.php:291` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/advanced-cache.php
+++ b/assets/advanced-cache.php
@@ -291 +291 @@
+// FIX: use an allowlist; validate_file($easyopt_serve) and restrict to a known base dir
 readfile( $easyopt_serve );
```

### 🟡 XSS — `assets/advanced-cache.php:294` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/advanced-cache.php
+++ b/assets/advanced-cache.php
@@ -294 +294 @@
+// FIX: esc_html( $easyopt_serve )   /* or esc_attr / wp_kses_post depending on context */
 echo gzdecode( (string) file_get_contents( $easyopt_serve ) );
```

### 🟡 LFI — `assets/advanced-cache.php:294` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/advanced-cache.php
+++ b/assets/advanced-cache.php
@@ -294 +294 @@
+// FIX: use an allowlist; validate_file($easyopt_serve) and restrict to a known base dir
 echo gzdecode( (string) file_get_contents( $easyopt_serve ) );
```

### 🟡 LFI — `assets/advanced-cache.php:296` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/advanced-cache.php
+++ b/assets/advanced-cache.php
@@ -296 +296 @@
+// FIX: use an allowlist; validate_file($easyopt_serve) and restrict to a known base dir
 readfile( $easyopt_serve );
```

### ⚪ HEADER_INJECTION — `includes/class-easyopt-cache.php:578` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-easyopt-cache.php
+++ b/includes/class-easyopt-cache.php
@@ -578 +578 @@
+                        // FIX: strip CR/LF and sanitize before header( $host )
                         header( 'Cache-Tag: ' . $host );
```

### ⚪ HEADER_INJECTION — `includes/class-easyopt-cache.php:597` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-easyopt-cache.php
+++ b/includes/class-easyopt-cache.php
@@ -597 +597 @@
+                // FIX: strip CR/LF and sanitize before header( $host )
                 header( 'Cache-Tag: ' . $host );
```

---

```
======================================
Round Summary

Target:          easy-optimizer
Version:         2.5.3
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      readfile( $easyopt_serve );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
