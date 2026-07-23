# Vulnerability Scan Report — `surerank` v1.9.2

- Generated: 2026-07-23 02:25:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7df616e42a5685e9f85542027efb9c2a7f4b1f3323b2907d9bdfbccecda0c669`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `inc/import-export/utils.php:414` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $image_url)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/inc/import-export/utils.php
+++ b/inc/import-export/utils.php
@@ -414 +414 @@
+// FIX: sanitize_file_name( basename( $file_array['tmp_name'] ) ) + base-dir containment check
 @unlink( $file_array['tmp_name'] ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPressVIPMinimum.Functions.RestrictedFunctions.file_ops_unlink
```

### 🟢 RCE — `inc/lib/bsf-analytics/class-bsf-analytics-events.php:232` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/inc/lib/bsf-analytics/class-bsf-analytics-events.php
+++ b/inc/lib/bsf-analytics/class-bsf-analytics-events.php
@@ -232 +232 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 call_user_func( $this->option_resolver['update'], $key, $value );
```

### ⚪ LFI — `inc/third-party-integrations/angie.php:484` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/third-party-integrations/angie.php
+++ b/inc/third-party-integrations/angie.php
@@ -484 +484 @@
+			// FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
 			$args['include'] = $ids;
```

---

```
======================================
Round Summary

Target:          surerank
Version:         1.9.2
Finding:         path_traversal via unlink
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      @unlink( $file_array['tmp_name'] ); // phpcs:ignore WordPress.PHP.NoSilencedErro
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
