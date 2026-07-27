# Vulnerability Scan Report — `mstore-api` v4.20.0

- Generated: 2026-07-27 13:17:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `36dca413c02ebb5b18325278b3f3c46d513bb8a4a2eddc62a402a645231cf71b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 8 |
| 🟢 likely_true_positive_dataflow | 13 |
| 🟣 authz_review | 5 |
| ⚫ likely_false_positive | 61 |

## Findings (candidates / confirmed)

### 🟠 LFI — `controllers/flutter-b2bking.php:845` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-b2bking.php
+++ b/controllers/flutter-b2bking.php
@@ -845 +845 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         $include = $request->get_param('include');
```

### 🟠 LFI — `controllers/flutter-b2bking.php:846` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-b2bking.php
+++ b/controllers/flutter-b2bking.php
@@ -846 +846 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         if (is_string($include)) {
```

### 🟠 LFI — `controllers/flutter-b2bking.php:847` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-b2bking.php
+++ b/controllers/flutter-b2bking.php
@@ -847 +847 @@
+            // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
             $include = array_filter(array_map('trim', explode(',', $include)), 'strlen');
```

### 🟠 LFI — `controllers/flutter-b2bking.php:849` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-b2bking.php
+++ b/controllers/flutter-b2bking.php
@@ -849 +849 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         if (!is_array($include) || empty($include)) {
```

### 🟠 LFI — `controllers/flutter-b2bking.php:870` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-b2bking.php
+++ b/controllers/flutter-b2bking.php
@@ -870 +870 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         foreach ($include as $pid) {
```

### 🟠 LFI — `controllers/helpers/vendor-wcfm.php:80` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/controllers/helpers/vendor-wcfm.php
+++ b/controllers/helpers/vendor-wcfm.php
@@ -80 +80 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         $include = $request->get_param('include');
```

### 🟠 LFI — `controllers/helpers/vendor-wcfm.php:87` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/controllers/helpers/vendor-wcfm.php
+++ b/controllers/helpers/vendor-wcfm.php
@@ -87 +87 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         if ($include && !is_array($include)) {
```

### 🟠 LFI — `controllers/helpers/vendor-wcfm.php:88` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/controllers/helpers/vendor-wcfm.php
+++ b/controllers/helpers/vendor-wcfm.php
@@ -88 +88 @@
+            // FIX: use an allowlist; validate_file($params['include']) and restrict to a known base dir
             $params['include'] = explode(',', $include);
```

### 🟢 LFI — `controllers/flutter-home.php:271` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-home.php
+++ b/controllers/flutter-home.php
@@ -271 +271 @@
+// FIX: use an allowlist; validate_file($params['include']) and restrict to a known base dir
 $params['include'] = [];
```

### 🟢 LFI — `controllers/flutter-home.php:276` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-home.php
+++ b/controllers/flutter-home.php
@@ -276 +276 @@
+// FIX: use an allowlist; validate_file($params['include']) and restrict to a known base dir
 $params['include'] = $include;
```

### 🟢 LFI — `controllers/helpers/apple-sign-in-helper.php:12` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $bundle_id/$team_id); second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/helpers/apple-sign-in-helper.php
+++ b/controllers/helpers/apple-sign-in-helper.php
@@ -12 +12 @@
+// FIX: use an allowlist; validate_file($private_key) and restrict to a known base dir
 $private_key = file_get_contents($file_path);
```

### 🟢 LFI — `controllers/helpers/firebase-message-helper.php:37` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file_to_upload)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/helpers/firebase-message-helper.php
+++ b/controllers/helpers/firebase-message-helper.php
@@ -37 +37 @@
+// FIX: use an allowlist; validate_file($fileContent) and restrict to a known base dir
 $fileContent = file_get_contents($source);
```

### 🟢 FILE_UPLOAD — `controllers/helpers/firebase-message-helper.php:45` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $file_to_upload)]: taint reaches wp_upload_bits

**Suggested fix (diff):**

```diff
--- a/controllers/helpers/firebase-message-helper.php
+++ b/controllers/helpers/firebase-message-helper.php
@@ -45 +45 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 wp_upload_bits($file_name, null, $fileContent);
```

### 🟢 PATH_TRAVERSAL — `functions/index.php:1160` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $image/$user_id)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/functions/index.php
+++ b/functions/index.php
@@ -1160 +1160 @@
+// FIX: sanitize_file_name( basename( $uploaddir["path"] ) ) + base-dir containment check
 file_put_contents($uploaddir["path"] . '/' . $avatar, $imgdata);
```

### 🟢 LFI — `functions/utils.php:77` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file_to_upload)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/functions/utils.php
+++ b/functions/utils.php
@@ -77 +77 @@
+// FIX: use an allowlist; validate_file($fileContent) and restrict to a known base dir
 $fileContent = file_get_contents($source);
```

### 🟢 FILE_UPLOAD — `functions/utils.php:80` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $file_to_upload)]: taint reaches wp_upload_bits

**Suggested fix (diff):**

```diff
--- a/functions/utils.php
+++ b/functions/utils.php
@@ -80 +80 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 wp_upload_bits($file_name, null, file_get_contents($source));
```

### 🟢 PATH_TRAVERSAL — `functions/utils.php:87` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file_to_upload)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/functions/utils.php
+++ b/functions/utils.php
@@ -87 +87 @@
+// FIX: sanitize_file_name( basename( $file_name ) ) + base-dir containment check
 unlink(FlutterUtils::get_old_json_file_path($file_name));
```

### 🟢 LFI — `functions/utils.php:148` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file_to_upload)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/functions/utils.php
+++ b/functions/utils.php
@@ -148 +148 @@
+// FIX: use an allowlist; validate_file($fileContent) and restrict to a known base dir
 $fileContent = file_get_contents($source);
```

### 🟢 LFI — `functions/utils.php:154` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file_to_upload)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/functions/utils.php
+++ b/functions/utils.php
@@ -154 +154 @@
+// FIX: use an allowlist; validate_file($file_name) and restrict to a known base dir
 wp_upload_bits($file_name, null, file_get_contents($source));
```

### 🟢 FILE_UPLOAD — `functions/utils.php:154` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $file_to_upload)]: taint reaches wp_upload_bits

**Suggested fix (diff):**

```diff
--- a/functions/utils.php
+++ b/functions/utils.php
@@ -154 +154 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 wp_upload_bits($file_name, null, file_get_contents($source));
```

### 🟢 PATH_TRAVERSAL — `functions/utils.php:181` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/functions/utils.php
+++ b/functions/utils.php
@@ -181 +181 @@
+// FIX: sanitize_file_name( basename( $filePath ) ) + base-dir containment check
 unlink($filePath);
```

### 🟣 BROKEN_ACCESS_CONTROL — `mstore-api.php:236` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mstore_update_limit_product`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax mstore_update_limit_product() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `mstore-api.php:237` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mstore_update_new_order_title`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax mstore_update_new_order_title() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `mstore-api.php:238` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mstore_update_new_order_message`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax mstore_update_new_order_message() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `mstore-api.php:239` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mstore_update_status_order_title`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax mstore_update_status_order_title() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `mstore-api.php:240` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mstore_update_status_order_message`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax mstore_update_status_order_message() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `controllers/flutter-2c2p.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-2c2p.php
+++ b/controllers/flutter-2c2p.php
@@ -68 +68 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-2c2p.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-2c2p.php
+++ b/controllers/flutter-2c2p.php
@@ -99 +99 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-auction.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-auction.php
+++ b/controllers/flutter-auction.php
@@ -91 +91 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-b2bking.php:576` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-b2bking.php
+++ b/controllers/flutter-b2bking.php
@@ -576 +576 @@
+        // FIX: use an allowlist; validate_file($params) and restrict to a known base dir
         $params        = json_decode(file_get_contents('php://input'), true) ?? [];
```

### ⚫ LFI — `controllers/flutter-b2bking.php:929` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-b2bking.php
+++ b/controllers/flutter-b2bking.php
@@ -929 +929 @@
+        // FIX: use an allowlist; validate_file($params) and restrict to a known base dir
         $params  = json_decode(file_get_contents('php://input'), true) ?? [];
```

### ⚫ LFI — `controllers/flutter-booking.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-booking.php
+++ b/controllers/flutter-booking.php
@@ -66 +66 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-cashfree.php:121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-cashfree.php
+++ b/controllers/flutter-cashfree.php
@@ -121 +121 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-cc-avenue.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-cc-avenue.php
+++ b/controllers/flutter-cc-avenue.php
@@ -49 +49 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-discount-rules.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-discount-rules.php
+++ b/controllers/flutter-discount-rules.php
@@ -50 +50 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-expresspay.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-expresspay.php
+++ b/controllers/flutter-expresspay.php
@@ -61 +61 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-expresspay.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-expresspay.php
+++ b/controllers/flutter-expresspay.php
@@ -109 +109 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-fib.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-fib.php
+++ b/controllers/flutter-fib.php
@@ -49 +49 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-iyzico.php:126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-iyzico.php
+++ b/controllers/flutter-iyzico.php
@@ -126 +126 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-midtrans.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-midtrans.php
+++ b/controllers/flutter-midtrans.php
@@ -60 +60 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-midtrans.php:90` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-midtrans.php
+++ b/controllers/flutter-midtrans.php
@@ -90 +90 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-modempay.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-modempay.php
+++ b/controllers/flutter-modempay.php
@@ -51 +51 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-notification.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-notification.php
+++ b/controllers/flutter-notification.php
@@ -70 +70 @@
+            // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
             $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-notification.php:148` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-notification.php
+++ b/controllers/flutter-notification.php
@@ -148 +148 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-notification.php:169` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-notification.php
+++ b/controllers/flutter-notification.php
@@ -169 +169 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-order.php:100` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-order.php
+++ b/controllers/flutter-order.php
@@ -100 +100 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-order.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-order.php
+++ b/controllers/flutter-order.php
@@ -137 +137 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-paid-memberships-pro.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-paid-memberships-pro.php
+++ b/controllers/flutter-paid-memberships-pro.php
@@ -105 +105 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-paystack.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-paystack.php
+++ b/controllers/flutter-paystack.php
@@ -60 +60 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-paystack.php:126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-paystack.php
+++ b/controllers/flutter-paystack.php
@@ -126 +126 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-paytm.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-paytm.php
+++ b/controllers/flutter-paytm.php
@@ -50 +50 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-phonepe.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-phonepe.php
+++ b/controllers/flutter-phonepe.php
@@ -47 +47 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-razorpay.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-razorpay.php
+++ b/controllers/flutter-razorpay.php
@@ -51 +51 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-review.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-review.php
+++ b/controllers/flutter-review.php
@@ -41 +41 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-smart-cod.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-smart-cod.php
+++ b/controllers/flutter-smart-cod.php
@@ -91 +91 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-stripe.php:208` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-stripe.php
+++ b/controllers/flutter-stripe.php
@@ -208 +208 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-tera-wallet.php:269` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-tera-wallet.php
+++ b/controllers/flutter-tera-wallet.php
@@ -269 +269 @@
+            // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
             $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-tera-wallet.php:295` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-tera-wallet.php
+++ b/controllers/flutter-tera-wallet.php
@@ -295 +295 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-tera-wallet.php:323` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-tera-wallet.php
+++ b/controllers/flutter-tera-wallet.php
@@ -323 +323 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-tera-wallet.php:371` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-tera-wallet.php
+++ b/controllers/flutter-tera-wallet.php
@@ -371 +371 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-tera-wallet.php:410` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-tera-wallet.php
+++ b/controllers/flutter-tera-wallet.php
@@ -410 +410 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-tera-wallet.php:492` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-tera-wallet.php
+++ b/controllers/flutter-tera-wallet.php
@@ -492 +492 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-tera-wallet.php:697` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-tera-wallet.php
+++ b/controllers/flutter-tera-wallet.php
@@ -697 +697 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-thawani.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-thawani.php
+++ b/controllers/flutter-thawani.php
@@ -47 +47 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-user.php:424` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-user.php
+++ b/controllers/flutter-user.php
@@ -424 +424 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-user.php:479` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-user.php
+++ b/controllers/flutter-user.php
@@ -479 +479 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-user.php:795` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-user.php
+++ b/controllers/flutter-user.php
@@ -795 +795 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-user.php:942` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-user.php
+++ b/controllers/flutter-user.php
@@ -942 +942 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-user.php:1024` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-user.php
+++ b/controllers/flutter-user.php
@@ -1024 +1024 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-user.php:1182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-user.php
+++ b/controllers/flutter-user.php
@@ -1182 +1182 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-user.php:1345` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-user.php
+++ b/controllers/flutter-user.php
@@ -1345 +1345 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-user.php:1409` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-user.php
+++ b/controllers/flutter-user.php
@@ -1409 +1409 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-user.php:1443` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-user.php
+++ b/controllers/flutter-user.php
@@ -1443 +1443 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-user.php:1540` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-user.php
+++ b/controllers/flutter-user.php
@@ -1540 +1540 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-user.php:1597` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-user.php
+++ b/controllers/flutter-user.php
@@ -1597 +1597 @@
+            // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
             $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-user.php:1645` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-user.php
+++ b/controllers/flutter-user.php
@@ -1645 +1645 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-user.php:1695` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-user.php
+++ b/controllers/flutter-user.php
@@ -1695 +1695 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-user.php:1725` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-user.php
+++ b/controllers/flutter-user.php
@@ -1725 +1725 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-vendor.php:691` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-vendor.php
+++ b/controllers/flutter-vendor.php
@@ -691 +691 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-wholesale.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-wholesale.php
+++ b/controllers/flutter-wholesale.php
@@ -71 +71 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-woo.php:715` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-woo.php
+++ b/controllers/flutter-woo.php
@@ -715 +715 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-woo.php:801` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-woo.php
+++ b/controllers/flutter-woo.php
@@ -801 +801 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-woo.php:855` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-woo.php
+++ b/controllers/flutter-woo.php
@@ -855 +855 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-woo.php:1036` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-woo.php
+++ b/controllers/flutter-woo.php
@@ -1036 +1036 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-woo.php:1102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-woo.php
+++ b/controllers/flutter-woo.php
@@ -1102 +1102 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-woo.php:1179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-woo.php
+++ b/controllers/flutter-woo.php
@@ -1179 +1179 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

### ⚫ LFI — `controllers/flutter-woo.php:1292` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/flutter-woo.php
+++ b/controllers/flutter-woo.php
@@ -1292 +1292 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          mstore-api
Version:         4.20.0
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      26  FalsePositives(x-verified): 61
Root Cause:      $include = $request->get_param('include');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
