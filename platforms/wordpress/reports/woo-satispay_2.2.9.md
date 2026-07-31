# Vulnerability Scan Report — `woo-satispay` v2.2.9

- Generated: 2026-07-31 15:00:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7734ccc953ba70693062e9b87cfdb0cc3d9bd09370a9d39e5833eb574b42f1d2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 OPEN_REDIRECT — `wc-satispay.php:160` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/wc-satispay.php
+++ b/wc-satispay.php
@@ -160 +160 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
 header('Location: '.$this->get_return_url($order));
```

### 🟢 HEADER_INJECTION — `wc-satispay.php:160` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/wc-satispay.php
+++ b/wc-satispay.php
@@ -160 +160 @@
+// FIX: strip CR/LF and sanitize before header( $this )
 header('Location: '.$this->get_return_url($order));
```

---

```
======================================
Round Summary

Target:          woo-satispay
Version:         2.2.9
Finding:         open_redirect via header_location
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      header('Location: '.$this->get_return_url($order));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
