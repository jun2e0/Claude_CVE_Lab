# Vulnerability Scan Report — `product-import-export-for-woo` v2.6.5

- Generated: 2026-07-24 12:20:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9d2dfc17c2e091b0377c4b8a5869e701071e24625d02f4c8d75c12035105f23b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 5 |

## Findings (candidates / confirmed)

### 🟠 LFI — `admin/modules/history/history.php:458` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/admin/modules/history/history.php
+++ b/admin/modules/history/history.php
@@ -458 +458 @@
+		// FIX: use an allowlist; validate_file($url_params_allowed) and restrict to a known base dir
 		$url_params_allowed=array(); //this array will only include the allowed $_GET params. This will use in pagination section
```

### 🟣 BROKEN_ACCESS_CONTROL — `class-wt-product-review-request.php:85` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wt_iew_dismiss_wc_pages_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_wc_pages_banner_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-wt-import-export-for-woo-admin.php:80` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wt_piew_top_header_loaded`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_top_header_loaded() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/banner/class-wbte-ema-banner.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_ema_banner_analytics_page_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wbte_ema_banner_analytics_page_dismiss_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/banner/class-wt-bfcm-twenty-twenty-five.php:91` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_sc_hide_promotion_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hide_smart_coupon_promotion_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/modules/export/export.php:118` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:iew_export_dismiss_adbanner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax iew_export_dismiss_adbanner() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          product-import-export-for-woo
Version:         2.6.5
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      $url_params_allowed=array(); //this array will only include the allowed $_GET pa
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
