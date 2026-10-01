# Vulnerability Scan Report — `vindi-payment-gateway` v1.4.7

- Generated: 2026-10-01 09:35:13Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `77ded853922839387b42cf38b7346f359e08030cdfcdf503b75bfcee93fc163a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `src/templates/admin-settings.html.php:27` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=vindi_merchant)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `src/templates/admin-settings.html.php:44` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=vindi_merchant)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `src/templates/admin-settings.html.php:47` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=vindi_merchant)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `src/services/Webhooks.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/services/Webhooks.php
+++ b/src/services/Webhooks.php
@@ -44 +44 @@
+        // FIX: use an allowlist; validate_file($raw_body) and restrict to a known base dir
         $raw_body = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          vindi-payment-gateway
Version:         1.4.7
Finding:         xss via echo
Status:          axis_review
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      <div class="below-h2 <?php echo $merchant !== false ? 'updated' : 'error'; ?>">
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
