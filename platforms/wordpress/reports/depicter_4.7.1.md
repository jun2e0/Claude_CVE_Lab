# Vulnerability Scan Report — `depicter` v4.7.1

- Generated: 2026-07-31 03:04:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e813ee9d362b92dd37dbb28272f7d943bccda590312f95e41b84db15cd9b4646`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ LFI — `app/src/Rules/Condition/Advanced/Cookie.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/app/src/Rules/Condition/Advanced/Cookie.php
+++ b/app/src/Rules/Condition/Advanced/Cookie.php
@@ -60 +60 @@
+		// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 		return $this->selectionMode === 'include' ? $isIncluded : ! $isIncluded;
```

### ⚫ LFI — `app/src/Rules/Condition/Audience/Browser.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/app/src/Rules/Condition/Audience/Browser.php
+++ b/app/src/Rules/Condition/Audience/Browser.php
@@ -105 +105 @@
+// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 return $this->selectionMode === 'include' ? $isIncluded : ! $isIncluded;
```

---

```
======================================
Round Summary

Target:          depicter
Version:         4.7.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
