# Vulnerability Scan Report — `royal-mcp` v1.4.36

- Generated: 2026-07-22 07:08:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f56339f5e744e40f835d503e0f898394bf93c5885ff7fb13cc4c587346f00468`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 HEADER_INJECTION — `includes/MCP/Server.php:913` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/MCP/Server.php
+++ b/includes/MCP/Server.php
@@ -913 +913 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header('Mcp-Session-Id', $new_session_id);
```

## Cross-verified false positives

### ⚫ LFI — `includes/OAuth/Server.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/OAuth/Server.php
+++ b/includes/OAuth/Server.php
@@ -141 +141 @@
+        // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
         $body = json_decode( file_get_contents( 'php://input' ), true );
```

---

```
======================================
Round Summary

Target:          royal-mcp
Version:         1.4.36
Finding:         header_injection via header
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $response->header('Mcp-Session-Id', $new_session_id);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
