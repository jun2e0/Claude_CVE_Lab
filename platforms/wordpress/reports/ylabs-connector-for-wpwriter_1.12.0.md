# Vulnerability Scan Report — `ylabs-connector-for-wpwriter` v1.12.0

- Generated: 2026-07-27 01:45:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2e0a89bbc9315b1f739f0895f975ab81b87114c0b011174cc72baeea21b02e58`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 HEADER_INJECTION — `ylabs-connector-for-wpwriter.php:352` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/ylabs-connector-for-wpwriter.php
+++ b/ylabs-connector-for-wpwriter.php
@@ -352 +352 @@
+// FIX: strip CR/LF and sanitize before header( $out )
 $out->header($key, $value);
```

### 🟢 HEADER_INJECTION — `ylabs-connector-for-wpwriter.php:411` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/ylabs-connector-for-wpwriter.php
+++ b/ylabs-connector-for-wpwriter.php
@@ -411 +411 @@
+// FIX: strip CR/LF and sanitize before header( $out )
 $out->header($key, $value);
```

---

```
======================================
Round Summary

Target:          ylabs-connector-for-wpwriter
Version:         1.12.0
Finding:         header_injection via header
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $out->header($key, $value);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
