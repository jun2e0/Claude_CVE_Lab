# Vulnerability Scan Report — `doofinder-for-woocommerce` v2.17.0

- Generated: 2026-09-01 04:27:48Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `55e9cd73dfacf2bdd4f055fa937982effe650245313a7b29cf0fadbae1228feb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 5 |
| 🧭 sweep_review | 6 |
| 🟢 likely_true_positive_dataflow | 2 |

> Knowledge base has 13 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 LFI — `includes/api/endpoints/class-endpoint-custom.php:534` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $config_request)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/api/endpoints/class-endpoint-custom.php
+++ b/includes/api/endpoints/class-endpoint-custom.php
@@ -534 +534 @@
+// FIX: use an allowlist; validate_file($config_request['ids']) and restrict to a known base dir
 'include'  => ! empty( $config_request['ids'] ) ? $config_request['ids'] : '',
```

### 🟢 LFI — `includes/api/endpoints/class-endpoint-product.php:652` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $config)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/api/endpoints/class-endpoint-product.php
+++ b/includes/api/endpoints/class-endpoint-product.php
@@ -652 +652 @@
+// FIX: use an allowlist; validate_file($config['ids']) and restrict to a known base dir
 'include'  => $config['ids'],
```

### 🔶 XSS — `views/wizard-step-all-in-one.php:30` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-migration.php:240` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-post.php:167` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/class-endpoints.php:81` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from UNSLASHED-REQUEST in check_secure_token - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `doofinder-for-woocommerce.php:422` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler register_ajax_action is [ANY-LOGGED-IN? | HIGH+SENSITIVE] with guard=doofinder-ajax-nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\class-index-status-handler.php:59` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $namespace_path /index-status -> index_status`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST $namespace_path /index-status reaches index_status() with NO authorization guard, and that path touches get_api_key() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\api\endpoints\class-endpoint-custom.php:79` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST self::CONTEXT self::ENDPOINT -> custom_endpoint`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST self::CONTEXT self::ENDPOINT reaches custom_endpoint() with NO authorization guard, and that path touches check_secure_token() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\api\endpoints\class-endpoint-post-category.php:50` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST self::CONTEXT self::ENDPOINT -> post_category_endpoint`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST self::CONTEXT self::ENDPOINT reaches post_category_endpoint() with NO authorization guard, and that path touches check_secure_token() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\api\endpoints\class-endpoint-product-category.php:51` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST self::CONTEXT self::ENDPOINT -> product_category_endpoint`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST self::CONTEXT self::ENDPOINT reaches product_category_endpoint() with NO authorization guard, and that path touches custom_endpoint() -> check_secure_token() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\api\endpoints\class-endpoint-product.php:114` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST self::CONTEXT self::ENDPOINT -> custom_product_endpoint`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST self::CONTEXT self::ENDPOINT reaches custom_product_endpoint() with NO authorization guard, and that path touches check_secure_token() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\api\endpoints\class-endpoint-single-script.php:50` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST self::CONTEXT self::ENDPOINT -> update_script_to_single_script`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST self::CONTEXT self::ENDPOINT reaches update_script_to_single_script() with NO authorization guard, and that path touches check_secure_token() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          doofinder-for-woocommerce
Version:         2.17.0
Finding:         lfi via include/require
Status:          likely_true_positive_dataflow
Candidates:      13  FalsePositives(x-verified): 0
Root Cause:      'include'  => ! empty( $config_request['ids'] ) ? $config_request['ids'] : '',
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
