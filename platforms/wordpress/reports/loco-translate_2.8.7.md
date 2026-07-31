# Vulnerability Scan Report — `loco-translate` v2.8.7

- Generated: 2026-07-31 13:47:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8f87c3c5b767d6bdd462c3a76e26ba89f5299919f3b67952a0bb0e1529b6da13`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 XXE — `lib/compiled/phpunit.php:13` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XXE candidate via dataflow [interprocedural (param $source)]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/lib/compiled/phpunit.php
+++ b/lib/compiled/phpunit.php
@@ -13 +13 @@
+// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 { $dom = new DOMDocument('1.0', 'UTF-8' ); $source = '<html><head><meta http-equiv="Content-Type" content="text/html; charset=UTF-8" /></head><body>'.$source.'</body></html>'; $used_errors = libxml_use_internal_errors(true); $opts = LIBXML_HTML_NODEFDTD; $parsed = $dom->loadHTML( $source, $opts ); $errors = libxml_get_errors(); $used_errors || libxml_use_internal_errors(false); libxml_clear_errors(); if( $errors || ! $parsed ){ $e = new Loco_error_ParseException('Unknown parse error'); foreach( $errors as $error ){ $e = new Loco_error_ParseException( trim($error->message) ); $e->setContext( $error->line, $error->column, $source ); if( LIBXML_ERR_FATAL === $error->level ){ throw $e; } } if( ! $parsed ){ throw $e; } } return $dom; }
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `src/admin/file/HeadController.php:97` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/admin/file/HeadController.php
+++ b/src/admin/file/HeadController.php
@@ -97 +97 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
                 if( wp_redirect($_SERVER['REQUEST_URI']) ){
```

### ⚫ LFI — `src/mvc/PostParams.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/mvc/PostParams.php
+++ b/src/mvc/PostParams.php
@@ -46 +46 @@
+            // FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
             $raw = (string) file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          loco-translate
Version:         2.8.7
Finding:         xxe via DOMDocument_load
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      { $dom = new DOMDocument('1.0', 'UTF-8' ); $source = '<html><head><meta http-equ
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
