# Vulnerability Scan Report — `wp-ulike` v5.1.2

- Generated: 2026-07-26 14:14:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f3156c43fa667c430f2f55434f6bc78608115780cade8da57526dee96655c962`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `admin/classes/class-wp-ulike-settings-api.php:547` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $query_args)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-wp-ulike-settings-api.php
+++ b/admin/classes/class-wp-ulike-settings-api.php
@@ -547 +547 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $options ) + allowlist
 $options = call_user_func( $type, $query_args );
```

### 🔵 LFI — `includes/classes/class-wp-ulike-overview.php:445` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-wp-ulike-overview.php
+++ b/includes/classes/class-wp-ulike-overview.php
@@ -445 +445 @@
+			// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 			$raw     = file_get_contents( $_FILES['settings_file']['tmp_name'] );
```

## Cross-verified false positives

### ⚫ LFI — `includes/functions/utilities.php:726` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/functions/utilities.php
+++ b/includes/functions/utilities.php
@@ -726 +726 @@
+		// FIX: use an allowlist; validate_file($chunk) and restrict to a known base dir
 		$chunk = file_get_contents( 'php://input', false, null, 0, $max_bytes + 1 );
```

---

```
======================================
Round Summary

Target:          wp-ulike
Version:         5.1.2
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $options = call_user_func( $type, $query_args );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
