# Vulnerability Scan Report — `jquery-categories-list` v4.1.1

- Generated: 2026-07-26 14:09:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `569091f89d905f74e845764560f383ca3cfe2d6d6559f861b9d784d12a1daa86`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 LFI — `classes/class-js-categories-list-rest-endpoints.php:152` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/classes/class-js-categories-list-rest-endpoints.php
+++ b/classes/class-js-categories-list-rest-endpoints.php
@@ -152 +152 @@
+		// FIX: use an allowlist; validate_file($include_or_exclude) and restrict to a known base dir
 		$include_or_exclude = $request->get_param( 'exclusionType' ) ?: 'include';
```

### 🟠 LFI — `classes/class-js-categories-list-rest-endpoints.php:153` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/classes/class-js-categories-list-rest-endpoints.php
+++ b/classes/class-js-categories-list-rest-endpoints.php
@@ -153 +153 @@
+		// FIX: use an allowlist; validate_file($include_or_exclude) and restrict to a known base dir
 		$include_or_exclude = in_array( $include_or_exclude, [ 'include', 'exclude' ], true ) ? $include_or_exclude : 'include';
```

### 🟠 LFI — `classes/class-js-categories-list-rest-endpoints.php:174` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/classes/class-js-categories-list-rest-endpoints.php
+++ b/classes/class-js-categories-list-rest-endpoints.php
@@ -174 +174 @@
+			// FIX: use an allowlist; validate_file($include_or_exclude) and restrict to a known base dir
 			'include'    => 'include' === $include_or_exclude ? $categories : [],
```

---

```
======================================
Round Summary

Target:          jquery-categories-list
Version:         4.1.1
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $include_or_exclude = $request->get_param( 'exclusionType' ) ?: 'include';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
