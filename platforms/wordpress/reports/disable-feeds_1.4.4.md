# Vulnerability Scan Report — `disable-feeds` v1.4.4

- Generated: 2026-08-02 12:32:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d643ae9d767af8de02878d65a2e65ede76674dd6714f2aadeb6eec0d40b4099e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 OPEN_REDIRECT — `disable-feeds.php:138` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/disable-feeds.php
+++ b/disable-feeds.php
@@ -138 +138 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $new_url, home_url() ) )
 wp_redirect( $new_url, 301 );
```

---

```
======================================
Round Summary

Target:          disable-feeds
Version:         1.4.4
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_redirect( $new_url, 301 );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
