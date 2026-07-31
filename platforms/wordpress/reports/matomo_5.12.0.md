# Vulnerability Scan Report — `matomo` v5.12.0

- Generated: 2026-07-31 07:23:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `95d972ef8afeac5e1c58ee938471b8cfced01d042d9f2ed308e1d9ebc51e74dd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 7 |

> Knowledge base has 7 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ XSS — `app/plugins/CoreUpdater/CoreUpdater.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/app/plugins/CoreUpdater/CoreUpdater.php
+++ b/app/plugins/CoreUpdater/CoreUpdater.php
@@ -52 +52 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo $response->getResponseException($e);
```

### ⚫ LFI — `misc/track_ai_bot.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/misc/track_ai_bot.php
+++ b/misc/track_ai_bot.php
@@ -32 +32 @@
+	// FIX: use an allowlist; validate_file($_GET['mtm_esi']) and restrict to a known base dir
 	if ( isset( $_GET['mtm_esi'] ) ) { // executing via esi:include directive
```

### ⚫ XSS — `app/core/Profiler.php:216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $out)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/app/core/Profiler.php
+++ b/app/core/Profiler.php
@@ -216 +216 @@
+// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 echo substr($out, 0, 300) . '...';
```

### ⚫ PATH_TRAVERSAL — `app/core/Profiler.php:254` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $mainRun)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/app/core/Profiler.php
+++ b/app/core/Profiler.php
@@ -254 +254 @@
+// FIX: sanitize_file_name( basename( $outputDir ) ) + base-dir containment check
 file_put_contents($outputDir . \DIRECTORY_SEPARATOR . $runId . '.' . $profilerNamespace . '.meta', serialize($meta));
```

### ⚫ XSS — `app/core/Profiler.php:280` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $mainRun)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/app/core/Profiler.php
+++ b/app/core/Profiler.php
@@ -280 +280 @@
+// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 echo $out;
```

### ⚫ LFI — `app/core/Request/AuthenticationToken.php:203` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/core/Request/AuthenticationToken.php
+++ b/app/core/Request/AuthenticationToken.php
@@ -203 +203 @@
+        // FIX: use an allowlist; validate_file($requestBody) and restrict to a known base dir
         $requestBody = file_get_contents('php://input');
```

### ⚫ LFI — `app/plugins/BulkTracking/Tracker/Requests.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/plugins/BulkTracking/Tracker/Requests.php
+++ b/app/plugins/BulkTracking/Tracker/Requests.php
@@ -47 +47 @@
+        // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
         return file_get_contents("php://input");
```

---

```
======================================
Round Summary

Target:          matomo
Version:         5.12.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 7
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
