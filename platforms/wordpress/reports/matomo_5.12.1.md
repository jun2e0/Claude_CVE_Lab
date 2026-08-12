# Vulnerability Scan Report — `matomo` v5.12.1

- Generated: 2026-08-12 06:13:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f2a48260edc89c1e7d23627f7978a921296dbbbeacc3e188d5e01f12e6bb8f04`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 8 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 7 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `app/plugins/CoreUpdater/CoreUpdater.php:52` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/app/plugins/CoreUpdater/CoreUpdater.php
+++ b/app/plugins/CoreUpdater/CoreUpdater.php
@@ -52 +52 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo $response->getResponseException($e);
```

### 🟠 LFI — `misc/track_ai_bot.php:32` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/misc/track_ai_bot.php
+++ b/misc/track_ai_bot.php
@@ -32 +32 @@
+	// FIX: use an allowlist; validate_file($_GET['mtm_esi']) and restrict to a known base dir
 	if ( isset( $_GET['mtm_esi'] ) ) { // executing via esi:include directive
```

### 🟢 XSS — `app/core/Profiler.php:216` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $out)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/app/core/Profiler.php
+++ b/app/core/Profiler.php
@@ -216 +216 @@
+// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 echo substr($out, 0, 300) . '...';
```

### 🟢 PATH_TRAVERSAL — `app/core/Profiler.php:254` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $mainRun)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/app/core/Profiler.php
+++ b/app/core/Profiler.php
@@ -254 +254 @@
+// FIX: sanitize_file_name( basename( $outputDir ) ) + base-dir containment check
 file_put_contents($outputDir . \DIRECTORY_SEPARATOR . $runId . '.' . $profilerNamespace . '.meta', serialize($meta));
```

### 🟢 XSS — `app/core/Profiler.php:280` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $mainRun)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/app/core/Profiler.php
+++ b/app/core/Profiler.php
@@ -280 +280 @@
+// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 echo $out;
```

### 🔶 FILE_UPLOAD — `app/core/Http.php:162` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in sendHttpRequestBy (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `app/core/Profiler.php:187` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in setupProfilerXHProf (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/WpMatomo/Admin/PluginSuggestions/Suggestions/AdvertisingConversionExport.php:77` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `matomo.php:245` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `app/core/Segment.php:242` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from UNSLASHED-REQUEST in initializeSegment - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `app/core/Segment.php:243` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from UNSLASHED-REQUEST in initializeSegment - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `app/core/Common.php:323` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from SLASHED-REQUEST in sanitizeInputValues - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `classes/WpMatomo/Admin/WhatsNewNotifications.php:110` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler on_dismiss_notification is [NO-GUARD | CRITICAL] with guard=wp_ajax_mtm_dismiss_whats_new and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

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
Version:         5.12.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      13  FalsePositives(x-verified): 2
Root Cause:      echo $response->getResponseException($e);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
