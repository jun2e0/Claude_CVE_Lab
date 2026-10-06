# Vulnerability Scan Report — `tutor-lms-migration-tool` v2.6.0

- Generated: 2026-10-06 05:57:22Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c358eee5b2bce48ded3438fb20d96c67c74804b9e66e7dbc76092c69a0776bfc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 8 |
| 🔶 axis_review | 3 |
| 🟣 authz_review | 9 |
| 🟣 authz_review | 9 |

## Findings (candidates / confirmed)

### 🟠 LFI — `classes/LDtoTutorExport.php:426` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/LDtoTutorExport.php
+++ b/classes/LDtoTutorExport.php
@@ -426 +426 @@
+                    // FIX: use an allowlist; validate_file($xmlContent) and restrict to a known base dir
                     $xmlContent = file_get_contents($_FILES['tutor_import_file']['tmp_name']);
```

### 🟠 XXE — `classes/LDtoTutorExport.php:429` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `simplexml_load`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches simplexml_load with no sanitizer/guard on the path. Dataflow: XXE candidate via dataflow [multi-hop]: taint reaches simplexml_load

**Suggested fix (diff):**

```diff
--- a/classes/LDtoTutorExport.php
+++ b/classes/LDtoTutorExport.php
@@ -429 +429 @@
+                    // FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
                     $xml_data = simplexml_load_string($xmlContent, null, LIBXML_NOCDATA);
```

### 🟠 LFI — `classes/LIFtoTutorMigration.php:1793` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/LIFtoTutorMigration.php
+++ b/classes/LIFtoTutorMigration.php
@@ -1793 +1793 @@
+				// FIX: use an allowlist; validate_file($xmlContent) and restrict to a known base dir
 				$xmlContent = file_get_contents( $_FILES['tutor_import_file']['tmp_name'] );
```

### 🟠 XXE — `classes/LIFtoTutorMigration.php:1801` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `simplexml_load`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches simplexml_load with no sanitizer/guard on the path. Dataflow: XXE candidate via dataflow [multi-hop]: taint reaches simplexml_load

**Suggested fix (diff):**

```diff
--- a/classes/LIFtoTutorMigration.php
+++ b/classes/LIFtoTutorMigration.php
@@ -1801 +1801 @@
+				// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 				$xml_data   = simplexml_load_string( $xmlContent, null, LIBXML_NOCDATA );
```

### 🟠 XXE — `classes/LIFtoTutorMigration.php:1816` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `simplexml_load`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches simplexml_load with no sanitizer/guard on the path. Dataflow: XXE candidate via dataflow [multi-hop]: taint reaches simplexml_load

**Suggested fix (diff):**

```diff
--- a/classes/LIFtoTutorMigration.php
+++ b/classes/LIFtoTutorMigration.php
@@ -1816 +1816 @@
+				// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 				$xml_data = simplexml_load_string( $xmlContent );
```

### 🟠 LFI — `classes/LPtoTutorMigration.php:920` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/LPtoTutorMigration.php
+++ b/classes/LPtoTutorMigration.php
@@ -920 +920 @@
+				// FIX: use an allowlist; validate_file($xmlContent) and restrict to a known base dir
 				$xmlContent = file_get_contents($_FILES['tutor_import_file']['tmp_name']);
```

### 🟠 XXE — `classes/LPtoTutorMigration.php:928` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `simplexml_load`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches simplexml_load with no sanitizer/guard on the path. Dataflow: XXE candidate via dataflow [multi-hop]: taint reaches simplexml_load

**Suggested fix (diff):**

```diff
--- a/classes/LPtoTutorMigration.php
+++ b/classes/LPtoTutorMigration.php
@@ -928 +928 @@
+				// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 				$xml_data = simplexml_load_string($xmlContent, null, LIBXML_NOCDATA);
```

### 🟠 XXE — `classes/LPtoTutorMigration.php:941` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `simplexml_load`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches simplexml_load with no sanitizer/guard on the path. Dataflow: XXE candidate via dataflow [multi-hop]: taint reaches simplexml_load

**Suggested fix (diff):**

```diff
--- a/classes/LPtoTutorMigration.php
+++ b/classes/LPtoTutorMigration.php
@@ -941 +941 @@
+				// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 				$xml_data = simplexml_load_string($xmlContent);
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/LDtoTutorExport.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_import_from_ld`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tutor_import_from_ld() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/LDtoTutorMigration.php:105` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:insert_tutor_migration_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax insert_tutor_migration_data() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/LDtoTutorMigration.php:107` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ld_reset_migrated_items_count`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ld_reset_migrated_items_count() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/LIFtoTutorMigration.php:99` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:insert_tutor_migration_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax insert_tutor_migration_data() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/LIFtoTutorMigration.php:101` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tlmt_reset_migrated_items_count`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tlmt_reset_migrated_items_count() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/LIFtoTutorMigration.php:107` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_import_from_xml_lif`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tutor_import_from_xml_lif() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/LPtoTutorMigration.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:insert_tutor_migration_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax insert_tutor_migration_data() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/LPtoTutorMigration.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tlmt_reset_migrated_items_count`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tlmt_reset_migrated_items_count() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/LPtoTutorMigration.php:55` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tutor_import_from_xml`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tutor_import_from_xml() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `classes/TutorLMSMigrationTool.php:176` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler install_tutor_plugin is [NO-GUARD | CRITICAL] with guard=wp_ajax_install_tutor_plugin and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/SalesData/MigrationHandler.php:70` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_handle_migration is [NO-GUARD | HIGH] with guard=wp_ajax_tlmt_migrate_sales_data and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/SalesData/MigrationHandler.php:168` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_delete_sales_data_history is [NO-GUARD | HIGH] with guard=wp_ajax_tlmt_delete_sales_data_history and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          tutor-lms-migration-tool
Version:         2.6.0
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      20  FalsePositives(x-verified): 0
Root Cause:      $xmlContent = file_get_contents($_FILES['tutor_import_file']['tmp_name']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
