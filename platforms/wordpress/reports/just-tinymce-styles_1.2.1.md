# Vulnerability Scan Report — `just-tinymce-styles` v1.2.1

- Generated: 2026-08-11 05:36:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6ca89396f43507e15e52fbae9a24d24593db707bab26445bb0d537f5eadac0b2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XXE — `controllers/FormatsController.php:43` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches DOMDocument_load with no sanitizer/guard on the path. Dataflow: XXE candidate via dataflow [multi-hop]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/controllers/FormatsController.php
+++ b/controllers/FormatsController.php
@@ -43 +43 @@
+		// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 		$model->load($_POST) && $model->save();
```

### 🟠 XXE — `controllers/PresetsController.php:35` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches DOMDocument_load with no sanitizer/guard on the path. Dataflow: XXE candidate via dataflow [multi-hop]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/controllers/PresetsController.php
+++ b/controllers/PresetsController.php
@@ -35 +35 @@
+		// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 		$model->load($_POST) && $model->import();
```

### 🟠 XXE — `controllers/SettingsController.php:38` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches DOMDocument_load with no sanitizer/guard on the path. Dataflow: XXE candidate via dataflow [multi-hop]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/controllers/SettingsController.php
+++ b/controllers/SettingsController.php
@@ -38 +38 @@
+		// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 		$model->load($_POST) && $model->save();
```

---

```
======================================
Round Summary

Target:          just-tinymce-styles
Version:         1.2.1
Finding:         xxe via DOMDocument_load
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $model->load($_POST) && $model->save();
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
