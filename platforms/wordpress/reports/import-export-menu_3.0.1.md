# Vulnerability Scan Report — `import-export-menu` v3.0.1

- Generated: 2026-10-06 06:26:42Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `37c24abc0118cc51d698ec09b50b88061515431f54960dcb3d250a22f1e6e05c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/Modules/Import/ImportModule.php:165` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Modules/Import/ImportModule.php
+++ b/includes/Modules/Import/ImportModule.php
@@ -165 +165 @@
+				// FIX: use an allowlist; validate_file($contents) and restrict to a known base dir
 				$contents = file_get_contents( $tmp ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- reading a validated upload temp file.
```

### 🟡 XSS — `includes/Modules/Export/ExportModule.php:120` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Modules/Export/ExportModule.php
+++ b/includes/Modules/Export/ExportModule.php
@@ -120 +120 @@
+// FIX: esc_html( $json )   /* or esc_attr / wp_kses_post depending on context */
 echo $json; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- JSON file body served as a download, not HTML.
```

---

```
======================================
Round Summary

Target:          import-export-menu
Version:         3.0.1
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $contents = file_get_contents( $tmp ); // phpcs:ignore WordPress.WP.AlternativeF
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
