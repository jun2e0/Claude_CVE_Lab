# Vulnerability Scan Report — `wordpress-popup` v7.8.14.1

- Generated: 2026-07-24 12:34:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `08930ed4be2ef8bd5d584d3fb636554a26f387d5bff581d7f126f0980a9f5596`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `inc/hustle-modules-common-admin-ajax.php:397` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/hustle-modules-common-admin-ajax.php
+++ b/inc/hustle-modules-common-admin-ajax.php
@@ -397 +397 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$wp_file = wp_handle_upload( $file, $overrides );
```

### 🟢 LFI — `inc/hustle-modules-common-admin-ajax.php:410` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/hustle-modules-common-admin-ajax.php
+++ b/inc/hustle-modules-common-admin-ajax.php
@@ -410 +410 @@
+// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 $file_content = file_get_contents( $filename ); // phpcs:ignore WordPress.WP.AlternativeFunctions
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/hustle-migration.php:94` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hustle_migrate_tracking`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax migrate_tracking_and_subscriptions() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `inc/front/hustle-module-front-ajax.php:1204` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/front/hustle-module-front-ajax.php
+++ b/inc/front/hustle-module-front-ajax.php
@@ -1204 +1204 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = file_get_contents( 'php://input' );
```

### ⚫ LFI — `inc/front/hustle-module-front-ajax.php:1257` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/front/hustle-module-front-ajax.php
+++ b/inc/front/hustle-module-front-ajax.php
@@ -1257 +1257 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = json_decode( file_get_contents( 'php://input' ) );
```

---

```
======================================
Round Summary

Target:          wordpress-popup
Version:         7.8.14.1
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 2
Root Cause:      $wp_file = wp_handle_upload( $file, $overrides );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
