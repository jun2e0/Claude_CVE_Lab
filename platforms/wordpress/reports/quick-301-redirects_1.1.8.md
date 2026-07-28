# Vulnerability Scan Report — `quick-301-redirects` v1.1.8

- Generated: 2026-07-28 01:50:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d7b0d117c521114048636bb67dc9cbea8286b0f25b8ca591f06b5c21f43713c2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `quick-301-redirects.php:325` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/quick-301-redirects.php
+++ b/quick-301-redirects.php
@@ -325 +325 @@
+			// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 			$file = fopen($filename, "r");
```

### 🟠 LFI — `quick-301-redirects.php:493` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/quick-301-redirects.php
+++ b/quick-301-redirects.php
@@ -493 +493 @@
+			// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 			$file = fopen($filename, "r");
```

### 🟡 LFI — `export-quick-301-redirects.php:28` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/export-quick-301-redirects.php
+++ b/export-quick-301-redirects.php
@@ -28 +28 @@
+// FIX: use an allowlist; validate_file($fd) and restrict to a known base dir
 if ($fd = fopen ($fullPath, "r")) {
```

### 🟡 XSS — `export-quick-301-redirects.php:45` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/export-quick-301-redirects.php
+++ b/export-quick-301-redirects.php
@@ -45 +45 @@
+// FIX: esc_html( $buffer )   /* or esc_attr / wp_kses_post depending on context */
 echo $buffer;
```

---

```
======================================
Round Summary

Target:          quick-301-redirects
Version:         1.1.8
Finding:         lfi via fopen
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $file = fopen($filename, "r");
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
