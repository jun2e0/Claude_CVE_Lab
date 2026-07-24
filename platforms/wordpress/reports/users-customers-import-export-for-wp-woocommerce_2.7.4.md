# Vulnerability Scan Report — `users-customers-import-export-for-wp-woocommerce` v2.7.4

- Generated: 2026-07-24 11:00:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3437f56048dccb3492ed280662cfbb74dd8d8ae50018624432e7cd26fd4d1221`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟠 LFI — `admin/modules/history/history.php:454` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/admin/modules/history/history.php
+++ b/admin/modules/history/history.php
@@ -454 +454 @@
+		// FIX: use an allowlist; validate_file($url_params_allowed) and restrict to a known base dir
 		$url_params_allowed=array(); //this array will only include the allowed $_GET params. This will use in pagination section
```

### 🟣 BROKEN_ACCESS_CONTROL — `user_import_export_review_request.php:83` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wt_iew_dismiss_wc_pages_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_wc_pages_banner_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-wt-import-export-for-woo-admin.php:84` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wt_uiew_top_header_loaded`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_users_top_header_loaded() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/banner/class-wbte-ema-banner.php:47` (medium confidence)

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

---

```
======================================
Round Summary

Target:          users-customers-import-export-for-wp-woocommerce
Version:         2.7.4
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $url_params_allowed=array(); //this array will only include the allowed $_GET pa
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
