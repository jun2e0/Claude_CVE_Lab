# Vulnerability Scan Report — `mihdan-index-now` v3.0.17

- Generated: 2026-08-12 02:46:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cee0c74d4b2fbae0a1cccc4c0b3079a3e514b0433852c75fa29d6c4416a7412f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 4 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `vendor-prefixed/google/auth/src/CredentialsLoader.php:79` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/vendor-prefixed/google/auth/src/CredentialsLoader.php
+++ b/vendor-prefixed/google/auth/src/CredentialsLoader.php
@@ -79 +79 @@
+        // FIX: use an allowlist; validate_file($jsonKey) and restrict to a known base dir
         $jsonKey = \file_get_contents($path);
```

### 🟠 LFI — `vendor-prefixed/google/auth/src/CredentialsLoader.php:106` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/vendor-prefixed/google/auth/src/CredentialsLoader.php
+++ b/vendor-prefixed/google/auth/src/CredentialsLoader.php
@@ -106 +106 @@
+        // FIX: use an allowlist; validate_file($jsonKey) and restrict to a known base dir
         $jsonKey = \file_get_contents($path);
```

### 🟠 LFI — `vendor-prefixed/google/auth/src/CredentialsLoader.php:220` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/vendor-prefixed/google/auth/src/CredentialsLoader.php
+++ b/vendor-prefixed/google/auth/src/CredentialsLoader.php
@@ -220 +220 @@
+        // FIX: use an allowlist; validate_file($jsonKey) and restrict to a known base dir
         $jsonKey = \file_get_contents($path);
```

### 🟡 XSS — `vendor-prefixed/symfony/translation/Resources/bin/translation-status.php:52` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/vendor-prefixed/symfony/translation/Resources/bin/translation-status.php
+++ b/vendor-prefixed/symfony/translation/Resources/bin/translation-status.php
@@ -52 +52 @@
+// FIX: esc_html( $argv[0] )   /* or esc_attr / wp_kses_post depending on context */
 echo \str_replace('translation-status.php', $argv[0], $usageInstructions);
```

### 🟢 RCE — `src/Utils.php:333` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $var)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/Utils.php
+++ b/src/Utils.php
@@ -333 +333 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $var ) + allowlist
 return is_scalar($var) ? call_user_func($callback, $var) : $var;
```

### 🟢 OPTIONS_WRITE — `src/Views/WPOSA.php:521` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Views/WPOSA.php
+++ b/src/Views/WPOSA.php
@@ -521 +521 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option($name, $value);
```

### 🔶 FILE_UPLOAD — `vendor-prefixed/guzzlehttp/psr7/src/Utils.php:399` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in streamFor (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `src/DBUpdates.php:56` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=crawlwp_lite_db_ver, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `src/DBUpdates.php:91` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `src/Utils.php:333` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from UNSLASHED-REQUEST in clean_data - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `src/Providers/Yandex/YandexWebmaster.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Providers/Yandex/YandexWebmaster.php
+++ b/src/Providers/Yandex/YandexWebmaster.php
@@ -108 +108 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(self::TOKEN_ENDPOINT, $data);
```

---

```
======================================
Round Summary

Target:          mihdan-index-now
Version:         3.0.17
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      10  FalsePositives(x-verified): 1
Root Cause:      $jsonKey = \file_get_contents($path);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
