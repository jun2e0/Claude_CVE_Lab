# Vulnerability Scan Report — `wp-migrate-db` v2.7.10

- Generated: 2026-07-31 12:40:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d36eeea29fdd52d580648cf8cb2b5c3af127d1706749924cbfc91ef6ae4f1241`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `class/Common/MigrationPersistence/Persistence.php:181` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/class/Common/MigrationPersistence/Persistence.php
+++ b/class/Common/MigrationPersistence/Persistence.php
@@ -181 +181 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_site_option($key, $state_data);
```

## Cross-verified false positives

### ⚫ LFI — `class/Common/Http/Helper.php:97` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/class/Common/Http/Helper.php
+++ b/class/Common/Http/Helper.php
@@ -97 +97 @@
+		// FIX: use an allowlist; validate_file($_POST) and restrict to a known base dir
 		$_POST = $_REQUEST = json_decode(file_get_contents('php://input'), true);
```

---

```
======================================
Round Summary

Target:          wp-migrate-db
Version:         2.7.10
Finding:         options_write via update_site_option
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      update_site_option($key, $state_data);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
