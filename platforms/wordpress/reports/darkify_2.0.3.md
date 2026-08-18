# Vulnerability Scan Report — `darkify` v2.0.3

- Generated: 2026-08-18 00:47:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `31ca0ca7a1e14ca5008dc8dbc3cffefb473b005dd212bf51102ed314e438939d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `src/Admin/Rest/SettingsRest.php:121` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Admin/Rest/SettingsRest.php
+++ b/src/Admin/Rest/SettingsRest.php
@@ -121 +121 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         \update_option($key, $data);
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/ReviewNotice/ReviewNotice.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:darkify-never-show-review-notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_review_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/ReviewNotice/ThemeAtelier_Offer_Banner.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:themeatelier_dismiss_offer_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_offer_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          darkify
Version:         2.0.3
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      \update_option($key, $data);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
