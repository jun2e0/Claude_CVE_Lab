# Vulnerability Scan Report — `easy-demo-importer` v2.0.1

- Generated: 2026-07-25 05:10:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1c116b15b7f8f0ece8d92e7ea3b17d8b1f860e6bb3b68689e3c94e597399ae24`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 6 |

## Findings (candidates / confirmed)

### 🟠 LFI — `inc/App/Manual/ManualImport.php:269` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/App/Manual/ManualImport.php
+++ b/inc/App/Manual/ManualImport.php
@@ -269 +269 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = (string) file_get_contents( $chunk['tmp_name'] );
```

### 🟢 PATH_TRAVERSAL — `inc/App/Manual/ManualImport.php:271` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/inc/App/Manual/ManualImport.php
+++ b/inc/App/Manual/ManualImport.php
@@ -271 +271 @@
+// FIX: sanitize_file_name( basename( $part ) ) + base-dir containment check
 file_put_contents( $part, $data, FILE_APPEND | LOCK_EX );
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/App/Ajax/Backend/ImportSettings.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sd_edi_import_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax response() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/App/Ajax/Backend/Initialize.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sd_edi_install_demo`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax response() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/App/Ajax/Backend/Initialize.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sd_edi_cancel_session`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax cancelSession() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/App/Ajax/Backend/InstallDemo.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sd_edi_import_xml`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax response() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/App/Ajax/Backend/InstallDemo.php:65` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sd_edi_regenerate_images`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax regenerateImages() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/App/Ajax/Backend/InstallDemo.php:66` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sd_edi_retry_media`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax retryMedia() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          easy-demo-importer
Version:         2.0.1
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      $data = (string) file_get_contents( $chunk['tmp_name'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
