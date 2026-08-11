# Vulnerability Scan Report — `pix-por-piggly` v2.1.2

- Generated: 2026-08-11 07:49:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f7f284d0f1d77dd42bb6fb331f6c4063c45d3644f703c4002320f9ec578c047c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 3 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `src/Core/Processors/ReceiptProcessor.php:131` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/src/Core/Processors/ReceiptProcessor.php
+++ b/src/Core/Processors/ReceiptProcessor.php
@@ -131 +131 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		if ( !\move_uploaded_file($FILE_TMPNAME , $file) )
```

### 🔶 XSS — `templates/admin/version-upgrader.php:40` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=wc_piggly_pix_version)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin/version-upgrader.php:45` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=wc_piggly_pix_dbversion)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `src/Core/Discount.php:175` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_payment_method_title, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          pix-por-piggly
Version:         2.1.2
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      if ( !\move_uploaded_file($FILE_TMPNAME , $file) )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
