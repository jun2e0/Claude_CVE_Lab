# Vulnerability Scan Report — `gutenverse-form` v2.8.2

- Generated: 2026-07-24 06:42:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cf9af7fecd32f5ea8f2ef962d798649acd915a65e1f9c37e7c107e97b8b90d56`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `lib/framework/includes/class-api.php:2075` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/framework/includes/class-api.php
+++ b/lib/framework/includes/class-api.php
@@ -2075 +2075 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include  = $request->get_param( 'include' );
```

### 🟠 LFI — `lib/framework/includes/class-api.php:2082` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/framework/includes/class-api.php
+++ b/lib/framework/includes/class-api.php
@@ -2082 +2082 @@
+				// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 				'include'    => $include,
```

### 🟠 LFI — `lib/framework/includes/class-api.php:2107` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/framework/includes/class-api.php
+++ b/lib/framework/includes/class-api.php
@@ -2107 +2107 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include   = $request->get_param( 'include' );
```

### 🟠 LFI — `lib/framework/includes/class-api.php:2114` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/framework/includes/class-api.php
+++ b/lib/framework/includes/class-api.php
@@ -2114 +2114 @@
+			// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 			'include'   => $include,
```

### 🟢 HEADER_INJECTION — `includes/class-api.php:226` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/class-api.php
+++ b/includes/class-api.php
@@ -226 +226 @@
+// FIX: strip CR/LF and sanitize before header( $file_title )
 header( 'Content-Disposition: attachment; filename=' . $file_title . '.csv' );
```

### ⚪ LFI — `lib/framework/includes/class-api.php:1701` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/framework/includes/class-api.php
+++ b/lib/framework/includes/class-api.php
@@ -1701 +1701 @@
+				// FIX: use an allowlist; validate_file($theme) and restrict to a known base dir
 				if ( ! in_array( (int) $theme->id, $filters['include'], true ) ) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/framework/init.php:203` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gutenverse_compatibility_notice_close`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax compatibility_notice_close() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/framework/includes/class-upgrader.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gutenverse_upgrader_framework_init_close`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax upgrader_framework_init_close() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          gutenverse-form
Version:         2.8.2
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      $include  = $request->get_param( 'include' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
