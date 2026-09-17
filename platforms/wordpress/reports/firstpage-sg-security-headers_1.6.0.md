# Vulnerability Scan Report — `firstpage-sg-security-headers` v1.6.0

- Generated: 2026-09-17 11:25:45Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `976ff6ec7259c814330679d9592d499deed4d40065815cef17ae018940dce276`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |

## Findings (candidates / confirmed)

### 🟢 XXE — `firstpage-sg-security-headers.php:772` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XXE candidate via dataflow [interprocedural (param $html)]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/firstpage-sg-security-headers.php
+++ b/firstpage-sg-security-headers.php
@@ -772 +772 @@
+// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 $loaded = $dom->loadHTML( $html, LIBXML_HTML_NOIMPLIED | LIBXML_HTML_NODEFDTD );
```

### 🟢 OPTIONS_WRITE — `includes/csp-workflow.php:137` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $document/$sources)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/csp-workflow.php
+++ b/includes/csp-workflow.php
@@ -137 +137 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( FPD_HEADERS_CSP_DISCOVERY_OPTION_NAME, $entries, false );
```

### 🟢 XXE — `includes/csp-workflow.php:147` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XXE candidate via dataflow [interprocedural (param $document/$html)]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/includes/csp-workflow.php
+++ b/includes/csp-workflow.php
@@ -147 +147 @@
+// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 $loaded = $dom->loadHTML( $html, LIBXML_HTML_NOIMPLIED | LIBXML_HTML_NODEFDTD );
```

### 🟢 OPTIONS_WRITE — `includes/csp-workflow.php:367` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $input)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/csp-workflow.php
+++ b/includes/csp-workflow.php
@@ -367 +367 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( FPD_HEADERS_CSP_VERIFICATION_OPTION_NAME, array( 'fingerprint' => fpd_headers_policy_fingerprint(), 'time' => time(), 'path' => $path, 'enforcement_confirmed' => false ), false );
```

---

```
======================================
Round Summary

Target:          firstpage-sg-security-headers
Version:         1.6.0
Finding:         xxe via DOMDocument_load
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $loaded = $dom->loadHTML( $html, LIBXML_HTML_NOIMPLIED | LIBXML_HTML_NODEFDTD );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
