# Vulnerability Scan Report — `amazonsimpleadmin` v1.10.3

- Generated: 2026-09-02 04:07:31Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8062d8aa95aa921817c125e01f248b684282e147368fb53bc170296a62a24b40`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 2 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟠 PATH_TRAVERSAL — `lib/Asa/Asa.php:53` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/lib/Asa/Asa.php
+++ b/lib/Asa/Asa.php
@@ -53 +53 @@
+        // FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
         file_put_contents($path . date('YmdHis') . '.txt', $out);
```

### 🟠 PATH_TRAVERSAL — `lib/Asa/Service/Amazon/Debug.php:134` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/lib/Asa/Service/Amazon/Debug.php
+++ b/lib/Asa/Service/Amazon/Debug.php
@@ -134 +134 @@
+        // FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
         file_put_contents($path . date('YmdHis') . '.xml', substr(var_export($response, true), 1, -1));
```

### 🟠 XSS — `lib/AsaZend/Rest/Server.php:284` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/AsaZend/Rest/Server.php
+++ b/lib/AsaZend/Rest/Server.php
@@ -284 +284 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo $response;
```

### 🟠 PATH_TRAVERSAL — `lib/AsaZend/Service/Amazon.php:169` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/lib/AsaZend/Service/Amazon.php
+++ b/lib/AsaZend/Service/Amazon.php
@@ -169 +169 @@
+            // FIX: sanitize_file_name( basename( $response ) ) + base-dir containment check
             file_put_contents(getenv('ASA_DEBUG_PATH') . date('YmdHis') . '.xml', substr(var_export($response->getBody(), true), 1, -1));
```

### 🟡 XSS — `AsaCore.php:1526` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/AsaCore.php
+++ b/AsaCore.php
@@ -1526 +1526 @@
+// FIX: esc_html( $search )   /* or esc_attr / wp_kses_post depending on context */
 echo esc_html_asa( preg_replace($search, $replace, $table) );
```

### 🟢 RCE — `lib/AsaZend/Rest/Server.php:238` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/lib/AsaZend/Rest/Server.php
+++ b/lib/AsaZend/Rest/Server.php
@@ -238 +238 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 $result = call_user_func_array($this->_functions[$this->_method]->getName(), $calling_args); //$this->_functions[$this->_method]->invokeArgs($calling_args);
```

### 🔵 XSS — `AsaCore.php:1375` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/AsaCore.php
+++ b/AsaCore.php
@@ -1375 +1375 @@
+                    // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                     echo wp_kses_asa( $this->collection->getSelectField('collection', $collection_id) );
```

### 🔵 XSS — `AsaCore.php:1409` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/AsaCore.php
+++ b/AsaCore.php
@@ -1409 +1409 @@
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
             echo esc_html_asa( $this->collection->getSelectField('select_manage_collection', $manage_collection_id) );
```

### 🔵 XSS — `include/asa_ajax_callback.php:30` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/include/asa_ajax_callback.php
+++ b/include/asa_ajax_callback.php
@@ -30 +30 @@
+    // FIX: esc_html( $asa )   /* or esc_attr / wp_kses_post depending on context */
     echo wp_kses_asa( $asa->parseTpl($asin, $tpl, $params) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `include/asa_ajax_callback.php:4` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:asa_async_load`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler asa_async_load_callback() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['amazonsimpleadmin'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/asa_ajax_callback.php:30` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=AJAX-NOPRIV, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `lib/Asa/Service/Amazon/Debug.php:48` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in itemLookup (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          amazonsimpleadmin
Version:         1.10.3
Finding:         path_traversal via file_put_contents
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 0
Root Cause:      file_put_contents($path . date('YmdHis') . '.txt', $out);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
