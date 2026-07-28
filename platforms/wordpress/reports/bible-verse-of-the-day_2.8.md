# Vulnerability Scan Report — `bible-verse-of-the-day` v2.8

- Generated: 2026-07-28 04:21:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `684a00b32ef901ba89a8b97329252476c39205d090ef24e4251720f33e6c5aae`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 SSRF — `bible-verse-of-the-day.php:65` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/bible-verse-of-the-day.php
+++ b/bible-verse-of-the-day.php
@@ -65 +65 @@
+		// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 		$result = wp_remote_get($url);
```

### 🟠 SSRF — `bible-verse-of-the-day.php:127` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/bible-verse-of-the-day.php
+++ b/bible-verse-of-the-day.php
@@ -127 +127 @@
+		// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 		$result = wp_remote_get($url);
```

---

```
======================================
Round Summary

Target:          bible-verse-of-the-day
Version:         2.8
Finding:         ssrf via wp_remote
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $result = wp_remote_get($url);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
