# Vulnerability Scan Report — `jquery-archive-list-widget` v6.3.1

- Generated: 2026-08-14 04:44:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d75b37b6f2fa9aa3077b2151b2ae5d3a643aa3fbd05bde5223f657d69c994425`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `classes/backend/class-js-archive-list-rest-endpoints.php:39` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/classes/backend/class-js-archive-list-rest-endpoints.php
+++ b/classes/backend/class-js-archive-list-rest-endpoints.php
@@ -39 +39 @@
+		// FIX: use an allowlist; validate_file($include_or_exclude) and restrict to a known base dir
 		$include_or_exclude = $request->get_param( 'exclusionType' ) ?? 'include';
```

### 🟠 LFI — `classes/backend/class-js-archive-list-rest-endpoints.php:42` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/classes/backend/class-js-archive-list-rest-endpoints.php
+++ b/classes/backend/class-js-archive-list-rest-endpoints.php
@@ -42 +42 @@
+		// FIX: use an allowlist; validate_file($include_or_exclude) and restrict to a known base dir
 		if ( 'include' === $include_or_exclude ) {
```

---

```
======================================
Round Summary

Target:          jquery-archive-list-widget
Version:         6.3.1
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $include_or_exclude = $request->get_param( 'exclusionType' ) ?? 'include';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
