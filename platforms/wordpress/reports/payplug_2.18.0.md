# Vulnerability Scan Report — `payplug` v2.18.0

- Generated: 2026-07-26 23:54:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1a8f785a3c12de1cbab66f4a74ac0c3ad0bb5559b22319bbf157fe7b975adb5d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟢 RCE — `src/Gateway/PayplugIpnResponse.php:51` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/Gateway/PayplugIpnResponse.php
+++ b/src/Gateway/PayplugIpnResponse.php
@@ -51 +51 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 call_user_func([$this, sprintf('process_%s_resource', $resource->object)], $resource);
```

### ⚪ SQLI — `src/PayplugWoocommerceRequest.php:423` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/PayplugWoocommerceRequest.php
+++ b/src/PayplugWoocommerceRequest.php
@@ -423 +423 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $order_id )   /* never interpolate raw */
             $order_id = $wpdb->get_var(
```

## Cross-verified false positives

### ⚫ LFI — `src/Admin/Ajax.php:590` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Admin/Ajax.php
+++ b/src/Admin/Ajax.php
@@ -590 +590 @@
+        // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
         $data = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `src/Admin/Ajax.php:631` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Admin/Ajax.php
+++ b/src/Admin/Ajax.php
@@ -631 +631 @@
+        // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
         $data = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `src/Gateway/PayplugIpnResponse.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Gateway/PayplugIpnResponse.php
+++ b/src/Gateway/PayplugIpnResponse.php
@@ -32 +32 @@
+        // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
         $input = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          payplug
Version:         2.18.0
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      call_user_func([$this, sprintf('process_%s_resource', $resource->object)], $reso
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
