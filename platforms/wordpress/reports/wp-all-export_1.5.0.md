# Vulnerability Scan Report — `wp-all-export` v1.5.0

- Generated: 2026-07-24 13:28:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5c0384f2021ea51bd6b6d70d5306251d221fd8ed5457129498f6bd9df791468b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 RCE — `actions/wp_ajax_wpae_preview.php:142` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `eval`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches eval

**Suggested fix (diff):**

```diff
--- a/actions/wp_ajax_wpae_preview.php
+++ b/actions/wp_ajax_wpae_preview.php
@@ -142 +142 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $exportQuery ) + allowlist
 $exportQuery = eval('return new WP_User_Query(array(' . $exportOptions['wp_query'] . ', \'offset\' => 0, \'number\' => 10));');
```

### 🟢 RCE — `actions/wp_ajax_wpae_preview.php:146` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `eval`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches eval

**Suggested fix (diff):**

```diff
--- a/actions/wp_ajax_wpae_preview.php
+++ b/actions/wp_ajax_wpae_preview.php
@@ -146 +146 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $exportQuery ) + allowlist
 $exportQuery = eval('return new WP_Comment_Query(array(' . $exportOptions['wp_query'] . ', \'offset\' => 0, \'number\' => 10));');
```

### 🟢 RCE — `actions/wp_ajax_wpae_preview.php:154` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `eval`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches eval

**Suggested fix (diff):**

```diff
--- a/actions/wp_ajax_wpae_preview.php
+++ b/actions/wp_ajax_wpae_preview.php
@@ -154 +154 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $exportQuery ) + allowlist
 $exportQuery = eval('return new WP_Query(array(' . $exportOptions['wp_query'] . ', \'offset\' => 0, \'posts_per_page\' => 10));');
```

## Cross-verified false positives

### ⚫ LFI — `src/Http/Router.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Http/Router.php
+++ b/src/Http/Router.php
@@ -12 +12 @@
+        // FIX: use an allowlist; validate_file($request) and restrict to a known base dir
         $request = new Request(file_get_contents('php://input'));
```

### ⚫ LFI — `wpae_api.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wpae_api.php
+++ b/wpae_api.php
@@ -19 +19 @@
+    // FIX: use an allowlist; validate_file($request) and restrict to a known base dir
     $request = new \Wpae\Http\Request(file_get_contents('php://input'));
```

---

```
======================================
Round Summary

Target:          wp-all-export
Version:         1.5.0
Finding:         rce via eval
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 2
Root Cause:      $exportQuery = eval('return new WP_User_Query(array(' . $exportOptions['wp_query
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
