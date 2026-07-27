# Vulnerability Scan Report — `flowpaper-lite-pdf-flipbook` v2.0.8

- Generated: 2026-07-27 06:55:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `471b134fc26b2a8a6006b2706fc439825b6d2d79561f6d25f0626be30353fa31`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 8 |

## Findings (candidates / confirmed)

### 🟢 HEADER_INJECTION — `flowpaper.php:67` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/flowpaper.php
+++ b/flowpaper.php
@@ -67 +67 @@
+// FIX: strip CR/LF and sanitize before header( $filesize )
 header('Content-Length: ' . $filesize);
```

### 🟢 HEADER_INJECTION — `flowpaper.php:114` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $filesize)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/flowpaper.php
+++ b/flowpaper.php
@@ -114 +114 @@
+// FIX: strip CR/LF and sanitize before header( $filesize )
 header("Content-Range: */$filesize");
```

### 🟢 XSS — `flowpaper.php:131` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $file)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/flowpaper.php
+++ b/flowpaper.php
@@ -131 +131 @@
+// FIX: esc_html( $contents )   /* or esc_attr / wp_kses_post depending on context */
 echo $contents;
```

### 🟢 LFI — `flowpaper.php:139` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $filename)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/flowpaper.php
+++ b/flowpaper.php
@@ -139 +139 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file=fopen($filename,"rb");
```

### 🟢 XSS — `flowpaper.php:200` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $filename)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/flowpaper.php
+++ b/flowpaper.php
@@ -200 +200 @@
+// FIX: esc_html( $first )   /* or esc_attr / wp_kses_post depending on context */
 echo "Content-range: bytes $first-$last/$filesize\r\n\r\n";
```

### 🟢 HEADER_INJECTION — `flowpaper.php:212` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $filename)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/flowpaper.php
+++ b/flowpaper.php
@@ -212 +212 @@
+// FIX: strip CR/LF and sanitize before header( $first )
 header("Content-Range: bytes $first-$last/$filesize");
```

### 🟢 HEADER_INJECTION — `flowpaper.php:220` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $filename)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/flowpaper.php
+++ b/flowpaper.php
@@ -220 +220 @@
+// FIX: strip CR/LF and sanitize before header( $filesize )
 header("Content-Length: $filesize");
```

### 🟢 LFI — `flowpaper.php:222` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $filename)]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/flowpaper.php
+++ b/flowpaper.php
@@ -222 +222 @@
+// FIX: use an allowlist; validate_file($filename) and restrict to a known base dir
 readfile($filename);
```

---

```
======================================
Round Summary

Target:          flowpaper-lite-pdf-flipbook
Version:         2.0.8
Finding:         header_injection via header
Status:          likely_true_positive_dataflow
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      header('Content-Length: ' . $filesize);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
