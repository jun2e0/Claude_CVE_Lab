# Vulnerability Scan Report — `free-php-version-info` v5.1.1

- Generated: 2026-09-20 00:47:40Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6519b9d8cc9ab9078c2dc5f7a73a719461080ed43d8c425706e6972ac7bfeb45`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 4 |
| 🧭 sweep_review | 4 |
| 🟢 likely_true_positive_dataflow | 4 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 PATH_TRAVERSAL — `bulk-updates.php:100` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/bulk-updates.php
+++ b/bulk-updates.php
@@ -100 +100 @@
+            // FIX: sanitize_file_name( basename( $_FILES['package'] ) ) + base-dir containment check
             if (!empty($_FILES['package']['tmp_name']) && is_uploaded_file($_FILES['package']['tmp_name'])) @unlink($_FILES['package']['tmp_name']);
```

### 🟠 FILE_DELETE — `bulk-updates.php:100` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/bulk-updates.php
+++ b/bulk-updates.php
@@ -100 +100 @@
+            // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
             if (!empty($_FILES['package']['tmp_name']) && is_uploaded_file($_FILES['package']['tmp_name'])) @unlink($_FILES['package']['tmp_name']);
```

### 🟢 SSRF — `backup-integration.php:284` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `curl_init`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $uploadTarget)]: taint reaches curl_init

**Suggested fix (diff):**

```diff
--- a/backup-integration.php
+++ b/backup-integration.php
@@ -284 +284 @@
+// FIX: wp_http_validate_url( $curl ) + host allowlist before the request
 $curl = curl_init($url);
```

### 🟢 SSRF — `backup-integration.php:312` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `curl_exec`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $uploadTarget)]: taint reaches curl_exec

**Suggested fix (diff):**

```diff
--- a/backup-integration.php
+++ b/backup-integration.php
@@ -312 +312 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = curl_exec($curl);
```

### 🟢 PATH_TRAVERSAL — `backup-integration.php:509` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/backup-integration.php
+++ b/backup-integration.php
@@ -509 +509 @@
+// FIX: sanitize_file_name( basename( $temporarySource ) ) + base-dir containment check
 @unlink($temporarySource);
```

### 🟢 FILE_DELETE — `backup-integration.php:509` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/backup-integration.php
+++ b/backup-integration.php
@@ -509 +509 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($temporarySource);
```

### 🔶 BROKEN_ACCESS_CONTROL — `bulk-updates.php:47` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler handle is [NO-GUARD | CRITICAL] with guard=admin_post_nopriv_wplc_ocu_bulk_plugins,admin_post_wplc_ocu_bulk_plugins and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `one-click-updates.php:444` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `privilege / auth / code`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler handle_update_plugins is [NO-GUARD | CRITICAL] with guard=admin_post_nopriv_wplc_ocu_update_plugins,admin_post_wplc_ocu_update_plugins and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `one-click-updates.php:410` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler handle_update_core is [NO-GUARD | HIGH] with guard=admin_post_nopriv_wplc_ocu_update_core,admin_post_wplc_ocu_update_core and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `one-click-updates.php:614` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler handle_update_themes is [NO-GUARD | HIGH+SENSITIVE] with guard=admin_post_nopriv_wplc_ocu_update_themes,admin_post_wplc_ocu_update_themes and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `bulk-updates.php:47` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `admin_post_nopriv_wplc_ocu_bulk_plugins -> handle`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. engine8 sweep: entry point admin_post_nopriv_wplc_ocu_bulk_plugins reaches handle() with NO authorization guard, and that path touches acquire_lock() -> delete() -> get() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `bulk-updates.php:47` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `admin_post_wplc_ocu_bulk_plugins -> handle`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. engine8 sweep: entry point admin_post_wplc_ocu_bulk_plugins reaches handle() with NO authorization guard, and that path touches acquire_lock() -> delete() -> get() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `one-click-updates.php:614` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `admin_post_nopriv_wplc_ocu_update_themes -> handle_update_themes`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. engine8 sweep: entry point admin_post_nopriv_wplc_ocu_update_themes reaches handle_update_themes() with NO authorization guard, and that path touches has_avada_theme() -> get() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `one-click-updates.php:614` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `admin_post_wplc_ocu_update_themes -> handle_update_themes`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. engine8 sweep: entry point admin_post_wplc_ocu_update_themes reaches handle_update_themes() with NO authorization guard, and that path touches has_avada_theme() -> get() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `bulk-updates.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/bulk-updates.php
+++ b/bulk-updates.php
@@ -53 +53 @@
+            // FIX: use an allowlist; validate_file($_POST) and restrict to a known base dir
             ? json_decode(file_get_contents('php://input', false, null, 0, 65536), true) : wp_unslash($_POST);
```

### ⚫ FILE_UPLOAD — `wp-database-migrator.php:77` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-database-migrator.php
+++ b/wp-database-migrator.php
@@ -77 +77 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             if (!move_uploaded_file($tmp_name, $stored_path)) {
```

### ⚫ XSS — `wp-database-migrator.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-database-migrator.php
+++ b/wp-database-migrator.php
@@ -137 +137 @@
+    // FIX: esc_html( $_POST['fpvi_old_url'] )   /* or esc_attr / wp_kses_post depending on context */
     echo '<input type="url" class="regular-text" id="fpvi_old_url" name="fpvi_old_url" placeholder="https://old-domain.com" value="' . esc_attr((string) ($_POST['fpvi_old_url'] ?? '')) . '" />';
```

### ⚫ XSS — `wp-database-migrator.php:144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-database-migrator.php
+++ b/wp-database-migrator.php
@@ -144 +144 @@
+    // FIX: esc_html( $_POST['fpvi_new_url'] )   /* or esc_attr / wp_kses_post depending on context */
     echo '<input type="url" class="regular-text" id="fpvi_new_url" name="fpvi_new_url" placeholder="https://new-domain.com" value="' . esc_attr((string) ($_POST['fpvi_new_url'] ?? home_url())) . '" required />';
```

---

```
======================================
Round Summary

Target:          free-php-version-info
Version:         5.1.1
Finding:         path_traversal via unlink
Status:          likely_true_positive
Candidates:      14  FalsePositives(x-verified): 4
Root Cause:      if (!empty($_FILES['package']['tmp_name']) && is_uploaded_file($_FILES['package'
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
