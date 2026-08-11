# Vulnerability Scan Report — `atec-cache-apcu` v2.3.77

- Generated: 2026-08-11 09:01:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `300e5e73c4f1c284034ae8c6a325225983f236bd5341a1ce04c33497607f0c79`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔶 FILE_UPLOAD — `includes/ATEC/CONFIG.php:450` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `BLACKLIST-UPLOAD`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: BLACKLIST-UPLOAD in init (reach=FRONTEND) - denies ? | misses: phar,phtml,pht,phtm,htaccess,user.ini,shtml,inc,php,php5

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/ATEC/INIT.php:705` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss_notice is [NO-GUARD | CRITICAL] with guard=wp_ajax_atec_admin_notice_dismiss and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ HEADER_INJECTION — `includes/atec-wpca-pcache.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/atec-wpca-pcache.php
+++ b/includes/atec-wpca-pcache.php
@@ -43 +43 @@
+	// FIX: strip CR/LF and sanitize before header( $uri )
 	if (str_contains($uri, '/password-reset/') || str_contains($uri, '/login/') || str_contains($uri, '/wp-admin/')) { @header('X-Cache: SKIP/LOGIN'); return; }
```

---

```
======================================
Round Summary

Target:          atec-cache-apcu
Version:         2.3.77
Finding:         file_upload via BLACKLIST-UPLOAD
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      denies ? | misses: phar,phtml,pht,phtm,htaccess,user.ini,shtml,inc,php,php5
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
