# Vulnerability Scan Report — `csv-importer` v0.4.2

- Generated: 2026-08-11 00:23:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9200f640cfb6715740a092ac4492f704690c8bc82cdb24c5a5d209b660bde896`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 XXE — `csv_importer.php:260` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches DOMDocument_load, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/csv_importer.php
+++ b/csv_importer.php
@@ -260 +260 @@
+        // FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
         if (!$csv->load($file)) {
```

### 🔵 FILE_DELETE — `csv_importer.php:291` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches unlink, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/csv_importer.php
+++ b/csv_importer.php
@@ -291 +291 @@
+            // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
             @unlink($file);
```

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `csv_importer.php:291` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches unlink, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/csv_importer.php
+++ b/csv_importer.php
@@ -291 +291 @@
+            // FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
             @unlink($file);
```

---

```
======================================
Round Summary

Target:          csv-importer
Version:         0.4.2
Finding:         xxe via DOMDocument_load
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      if (!$csv->load($file)) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
