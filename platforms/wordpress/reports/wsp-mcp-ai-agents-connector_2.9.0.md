# Vulnerability Scan Report — `wsp-mcp-ai-agents-connector` v2.9.0

- Generated: 2026-09-18 00:29:30Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cd3278c62e149478ed07e66253fe53e159c9a6b570ccf603ead9fc3ca82167ed`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `includes/admin/connection-page.php:201` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/connection-page.php
+++ b/includes/admin/connection-page.php
@@ -201 +201 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( WSP_MCP_OAUTH_OPTION, $enable ? 1 : 0, false );
```

### 🟢 HEADER_INJECTION — `includes/server/class-mcp-server.php:189` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $id/$params)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/server/class-mcp-server.php
+++ b/includes/server/class-mcp-server.php
@@ -189 +189 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'Mcp-Session-Id', $session_id );
```

### 🟢 RCE — `includes/server/class-mcp-server.php:232` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $id/$params)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/server/class-mcp-server.php
+++ b/includes/server/class-mcp-server.php
@@ -232 +232 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 $result = call_user_func( $spec['callback'], $args );
```

## Cross-verified false positives

### ⚫ LFI — `includes/server/class-oauth-server.php:321` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/server/class-oauth-server.php
+++ b/includes/server/class-oauth-server.php
@@ -321 +321 @@
+		// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 		$raw  = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          wsp-mcp-ai-agents-connector
Version:         2.9.0
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      update_option( WSP_MCP_OAUTH_OPTION, $enable ? 1 : 0, false );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
