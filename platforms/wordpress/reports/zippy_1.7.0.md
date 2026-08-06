# Vulnerability Scan Report — `zippy` v1.7.0

- Generated: 2026-08-06 06:51:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e59c1724c5befc08e1a53817ac0bbd31a032ee9ea167b4db8f4941f79c5ea379`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `ZippyCore.php:95` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/ZippyCore.php
+++ b/ZippyCore.php
@@ -95 +95 @@
+            // FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_HOST'] )
             header('Content-Disposition: attachment; filename=' . (empty($_SERVER['HTTP_HOST']) ? 'www' : $_SERVER['HTTP_HOST']) . '-' . microtime(true) . '.zip');
```

### 🟡 LFI — `ZippyCore.php:176` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ZippyCore.php
+++ b/ZippyCore.php
@@ -176 +176 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 readfile($path);
```

### 🔵 HEADER_INJECTION — `ZippyCore.php:173` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches header, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ZippyCore.php
+++ b/ZippyCore.php
@@ -173 +173 @@
+                // FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_HOST'] )
                 header('Content-Disposition: attachment; filename=' . (empty($_SERVER['HTTP_HOST']) ? 'www' : $_SERVER['HTTP_HOST']) . '-' . $fileName);
```

---

```
======================================
Round Summary

Target:          zippy
Version:         1.7.0
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      header('Content-Disposition: attachment; filename=' . (empty($_SERVER['HTTP_HOST
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
