# Vulnerability Scan Report — `worker` v4.9.35

- Generated: 2026-07-31 13:41:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dbc7169826190fcda3d75afbb279daa509d406263b93e120ed91b97309cd238a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| ⚫ likely_false_positive | 4 |

> Knowledge base has 7 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `init.php:134` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -134 +134 @@
+            // FIX: strip CR/LF and sanitize before header( $siteUrl )
             header('Location: '.htmlspecialchars($siteUrl, ENT_QUOTES));
```

### 🟠 OPEN_REDIRECT — `src/MWP/EventListener/PublicRequest/CommandListener.php:121` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/src/MWP/EventListener/PublicRequest/CommandListener.php
+++ b/src/MWP/EventListener/PublicRequest/CommandListener.php
@@ -121 +121 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $requestUri, home_url() ) )
             header('Location: '.site_url('wp-login.php?redirect_to='.urlencode($requestUri)));
```

### 🟠 HEADER_INJECTION — `src/MWP/EventListener/PublicRequest/CommandListener.php:121` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/src/MWP/EventListener/PublicRequest/CommandListener.php
+++ b/src/MWP/EventListener/PublicRequest/CommandListener.php
@@ -121 +121 @@
+            // FIX: strip CR/LF and sanitize before header( $requestUri )
             header('Location: '.site_url('wp-login.php?redirect_to='.urlencode($requestUri)));
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `init.php:134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -134 +134 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $siteUrl, home_url() ) )
             header('Location: '.htmlspecialchars($siteUrl, ENT_QUOTES));
```

### ⚫ LFI — `src/MWP/Worker/Request.php:292` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/src/MWP/Worker/Request.php
+++ b/src/MWP/Worker/Request.php
@@ -292 +292 @@
+            // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
             return fopen('php://input', 'rb');
```

### ⚫ LFI — `src/MWP/Worker/Request.php:296` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/MWP/Worker/Request.php
+++ b/src/MWP/Worker/Request.php
@@ -296 +296 @@
+            // FIX: use an allowlist; validate_file($this) and restrict to a known base dir
             $this->content = file_get_contents('php://input');
```

### ⚫ XSS — `init.php:132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -132 +132 @@
+            // FIX: esc_html( $siteUrl )   /* or esc_attr / wp_kses_post depending on context */
             printf('<meta http-equiv="refresh" content="0; url=%s">', htmlspecialchars($siteUrl, ENT_QUOTES));
```

---

```
======================================
Round Summary

Target:          worker
Version:         4.9.35
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 4
Root Cause:      header('Location: '.htmlspecialchars($siteUrl, ENT_QUOTES));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
