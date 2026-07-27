# Vulnerability Scan Report — `packeta` v2.3.1

- Generated: 2026-07-27 10:02:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e255e4e4b50cd4ecdfeb435f7f9cf9ac5af3d1b6018792a90e04acb1c559423c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `deps/tracy/tracy/src/Tracy/Session/FileSession.php:38` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/deps/tracy/tracy/src/Tracy/Session/FileSession.php
+++ b/deps/tracy/tracy/src/Tracy/Session/FileSession.php
@@ -38 +38 @@
+        // FIX: use an allowlist; validate_file($id) and restrict to a known base dir
         if (!\is_string($id) || !\preg_match('#^\\w{10}\\z#i', $id) || !($file = @\fopen($path = $this->dir . '/' . self::FilePrefix . $id, 'r+'))) {
```

### 🟠 HEADER_INJECTION — `deps/tracy/tracy/src/Tracy/Session/FileSession.php:40` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/deps/tracy/tracy/src/Tracy/Session/FileSession.php
+++ b/deps/tracy/tracy/src/Tracy/Session/FileSession.php
@@ -40 +40 @@
+            // FIX: strip CR/LF and sanitize before header( $this )
             \setcookie($this->cookieName, $id, \time() + self::CookieLifetime, '/', '', \false, \true);
```

### 🟠 LFI — `deps/tracy/tracy/src/Tracy/Session/FileSession.php:41` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/deps/tracy/tracy/src/Tracy/Session/FileSession.php
+++ b/deps/tracy/tracy/src/Tracy/Session/FileSession.php
@@ -41 +41 @@
+            // FIX: use an allowlist; validate_file($file) and restrict to a known base dir
             $file = @\fopen($path = $this->dir . '/' . self::FilePrefix . $id, 'c+');
```

### 🟡 XSS — `deps/tracy/tracy/src/Tracy/BlueScreen/assets/section-cli.phtml:27` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/deps/tracy/tracy/src/Tracy/BlueScreen/assets/section-cli.phtml
+++ b/deps/tracy/tracy/src/Tracy/BlueScreen/assets/section-cli.phtml
@@ -27 +27 @@
+// FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
 <tr><th><?= Helpers::escapeHtml($k) ?></th><td><?= $dump($v, $k) ?></td></tr>
```

### 🟡 XSS — `deps/tracy/tracy/src/Tracy/BlueScreen/assets/section-environment.phtml:46` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/deps/tracy/tracy/src/Tracy/BlueScreen/assets/section-environment.phtml
+++ b/deps/tracy/tracy/src/Tracy/BlueScreen/assets/section-environment.phtml
@@ -46 +46 @@
+// FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
 <tr><th><?= Helpers::escapeHtml($k) ?></th><td><?= $dump($v, $k) ?></td></tr>
```

### 🟡 XSS — `deps/tracy/tracy/src/Tracy/BlueScreen/assets/section-http.phtml:34` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/deps/tracy/tracy/src/Tracy/BlueScreen/assets/section-http.phtml
+++ b/deps/tracy/tracy/src/Tracy/BlueScreen/assets/section-http.phtml
@@ -34 +34 @@
+// FIX: esc_html( $_SERVER['REQUEST_METHOD'] )   /* or esc_attr / wp_kses_post depending on context */
 <h3><?= Helpers::escapeHtml($_SERVER['REQUEST_METHOD'] ?? 'URL') ?> <a href="<?= Helpers::escapeHtml($source) ?>" target="_blank" rel="noreferrer noopener" style="font-weight: normal"><?= Helpers::escapeHtml($source) ?></a></h3>
```

## Cross-verified false positives

### ⚫ LFI — `deps/nette/http/src/Http/RequestFactory.php:57` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/deps/nette/http/src/Http/RequestFactory.php
+++ b/deps/nette/http/src/Http/RequestFactory.php
@@ -57 +57 @@
+            // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
             return \file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          packeta
Version:         2.3.1
Finding:         lfi via fopen
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 1
Root Cause:      if (!\is_string($id) || !\preg_match('#^\\w{10}\\z#i', $id) || !($file = @\fopen
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
