# Vulnerability Scan Report — `wp-force-lowercase-urls` v2.0.1

- Generated: 2026-09-30 10:40:14Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f18743008f117b018b7c22481ad6d7b7e2c35dbc93c09c1fe64157d3ee5b6a02`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 HEADER_INJECTION — `wp-force-lowercase-urls.php:57` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/wp-force-lowercase-urls.php
+++ b/wp-force-lowercase-urls.php
@@ -57 +57 @@
+// FIX: strip CR/LF and sanitize before header( $lc_url )
 header('Location: '.$lc_url, TRUE, 301);
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `wp-force-lowercase-urls.php:57` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/wp-force-lowercase-urls.php
+++ b/wp-force-lowercase-urls.php
@@ -57 +57 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $lc_url, home_url() ) )
 header('Location: '.$lc_url, TRUE, 301);
```

---

```
======================================
Round Summary

Target:          wp-force-lowercase-urls
Version:         2.0.1
Finding:         header_injection via header
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      header('Location: '.$lc_url, TRUE, 301);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
