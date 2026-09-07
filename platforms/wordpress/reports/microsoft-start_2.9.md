# Vulnerability Scan Report — `microsoft-start` v2.9

- Generated: 2026-09-07 13:24:49Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c1658ffa870db07221d29f23153576d7b45890eda02ed0c129487a575de0bf51`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `services/Options.php:17` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/services/Options.php
+++ b/services/Options.php
@@ -17 +17 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option('msn_' . $key, $value);
```

### 🔵 LFI — `routes/postApi.php:135` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/routes/postApi.php
+++ b/routes/postApi.php
@@ -135 +135 @@
+                    // FIX: use an allowlist; validate_file($ids) and restrict to a known base dir
                     "include" => $ids
```

### 🔵 LFI — `routes/postApi.php:261` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/routes/postApi.php
+++ b/routes/postApi.php
@@ -261 +261 @@
+                    // FIX: use an allowlist; validate_file($ids) and restrict to a known base dir
                     "include" => $ids
```

## Cross-verified false positives

### ⚫ LFI — `services/MSPostConvertService.php:153` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/services/MSPostConvertService.php
+++ b/services/MSPostConvertService.php
@@ -153 +153 @@
+        // FIX: use an allowlist; validate_file($post_request_data) and restrict to a known base dir
         $post_request_data = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `services/MSPostMetaService.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/services/MSPostMetaService.php
+++ b/services/MSPostMetaService.php
@@ -37 +37 @@
+        // FIX: use an allowlist; validate_file($post_request_data) and restrict to a known base dir
         $post_request_data = json_decode(file_get_contents('php://input'), true);
```

### ⚫ SSRF — `services/MSNClient.php:361` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $config)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/services/MSNClient.php
+++ b/services/MSNClient.php
@@ -361 +361 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($request_url, array('headers' => $header, 'timeout' => $timeout));
```

### ⚫ SSRF — `services/MSNClient.php:365` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $config)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/services/MSNClient.php
+++ b/services/MSNClient.php
@@ -365 +365 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request($request_url, array('method' => 'PUT', 'headers' => $header, 'body' => json_encode($body), 'timeout' => $timeout));
```

---

```
======================================
Round Summary

Target:          microsoft-start
Version:         2.9
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 4
Root Cause:      return update_option('msn_' . $key, $value);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
