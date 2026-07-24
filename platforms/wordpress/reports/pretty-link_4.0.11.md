# Vulnerability Scan Report — `pretty-link` v4.0.11

- Generated: 2026-07-24 15:54:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8fbebc74aa6ab36b6f181b7c9e441cd260a9254791f00d7112836c629818726f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 3 |

## Findings (candidates / confirmed)

### 🟠 LFI — `src/Rest/Controllers/LinksController.php:182` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/src/Rest/Controllers/LinksController.php
+++ b/src/Rest/Controllers/LinksController.php
@@ -182 +182 @@
+                // FIX: use an allowlist; validate_file($request) and restrict to a known base dir
                 (array) ($request->get_param('include') ?: [])
```

### 🟢 OPEN_REDIRECT — `src/Redirect/Engine.php:294` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/Redirect/Engine.php
+++ b/src/Redirect/Engine.php
@@ -294 +294 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $target, home_url() ) )
 wp_redirect($target, $status, 'Pretty Links');
```

### 🟢 OPEN_REDIRECT — `src/Redirect/Engine.php:304` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/src/Redirect/Engine.php
+++ b/src/Redirect/Engine.php
@@ -304 +304 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $target, home_url() ) )
 header('Location: ' . str_replace(["\r", "\n"], '', $target), true, 302);
```

### 🟢 HEADER_INJECTION — `src/Redirect/Engine.php:304` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/src/Redirect/Engine.php
+++ b/src/Redirect/Engine.php
@@ -304 +304 @@
+// FIX: strip CR/LF and sanitize before header( $target )
 header('Location: ' . str_replace(["\r", "\n"], '', $target), true, 302);
```

---

```
======================================
Round Summary

Target:          pretty-link
Version:         4.0.11
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      (array) ($request->get_param('include') ?: [])
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
