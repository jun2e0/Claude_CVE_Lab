# Vulnerability Scan Report — `backup` v3.1.23.6

- Generated: 2026-09-13 02:52:03Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `90f7a6f61609c3c42cf7ec126532cf81c16d8bf61e8d015485d99987e545aee7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 4 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `src/JetBackup/Restore/restore.template.php:53` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/src/JetBackup/Restore/restore.template.php
+++ b/src/JetBackup/Restore/restore.template.php
@@ -53 +53 @@
+			// FIX: esc_html( $queue_id )   /* or esc_attr / wp_kses_post depending on context */
 			queue_id: '<?php echo $queue_id; ?>',
```

### 🟢 RCE — `src/JetBackup/ResumableTask/ResumableTask.php:190` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $data)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/JetBackup/ResumableTask/ResumableTask.php
+++ b/src/JetBackup/ResumableTask/ResumableTask.php
@@ -190 +190 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $func ) + allowlist
 call_user_func_array($func, [$key, $value, $data['total']]);
```

### ⚪ XSS — `src/JetBackup/Restore/restore.template.php:28` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/JetBackup/Restore/restore.template.php
+++ b/src/JetBackup/Restore/restore.template.php
@@ -28 +28 @@
+// FIX: esc_html( $queue_id )   /* or esc_attr / wp_kses_post depending on context */
 if(!$queue_id) die('Queue id not provided');
```

### 🔶 BROKEN_ACCESS_CONTROL — `src/JetBackup/Wordpress/Wordpress.php:129` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler verifyNonce is [ANY-LOGGED-IN? | READ-ONLY+SENSITIVE] with guard=jetbackup_nonce_ and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `src/JetBackup/Ajax/Ajax.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/JetBackup/Ajax/Ajax.php
+++ b/src/JetBackup/Ajax/Ajax.php
@@ -30 +30 @@
+		// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 		$input = file_get_contents("php://input");
```

---

```
======================================
Round Summary

Target:          backup
Version:         3.1.23.6
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      queue_id: '<?php echo $queue_id; ?>',
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
