# Vulnerability Scan Report — `estimated-delivery-for-woocommerce` v2.0.0

- Generated: 2026-09-13 08:04:20Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `815579beef91beac400ddcfd70c5a0f52c76747c6ef57c88f7fc559ff90a9405`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 53 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `includes/admin-options-page.php:88` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $post_data)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin-options-page.php
+++ b/includes/admin-options-page.php
@@ -88 +88 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option($option_name, isset($post_data[$option_name]) ? '1' : '0');
```

### 🟢 OPTIONS_WRITE — `includes/admin-options-page.php:94` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $post_data)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin-options-page.php
+++ b/includes/admin-options-page.php
@@ -94 +94 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option($option_name, $value);
```

### 🟢 OPTIONS_WRITE — `includes/admin-options-page.php:100` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $post_data)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin-options-page.php
+++ b/includes/admin-options-page.php
@@ -100 +100 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option($option_name, edw_admin_sanitize_location_rules($post_data[$option_name] ?? ''));
```

### 🟣 BROKEN_ACCESS_CONTROL — `class.api.php:6` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:edw_get_estimate_dates`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler edw_get_estimate_dates() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/dokanmarketplace-metabox.php:20` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/dokanmarketplace-metabox.php:29` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_max_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/dokanmarketplace-metabox.php:37` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_days_outstock)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/dokanmarketplace-metabox.php:46` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_max_days_outstock)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/dokanmarketplace-metabox.php:54` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_days_backorders)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/dokanmarketplace-metabox.php:63` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_max_days_backorders)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/dokanmarketplace-metabox.php:85` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/dokanmarketplace-metabox.php:90` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/dokanmarketplace-metabox.php:95` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/dokanmarketplace-metabox.php:100` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/dokanmarketplace-metabox.php:105` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/dokanmarketplace-metabox.php:110` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/dokanmarketplace-metabox.php:115` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/metabox-product.php:14` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_overwrite)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/metabox-product.php:22` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/metabox-product.php:31` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_max_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/metabox-product.php:39` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_days_outstock)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/metabox-product.php:48` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_max_days_outstock)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/metabox-product.php:56` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_days_backorders)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/metabox-product.php:65` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_max_days_backorders)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/metabox-product.php:87` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/metabox-product.php:92` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/metabox-product.php:97` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/metabox-product.php:102` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/metabox-product.php:107` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/metabox-product.php:112` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/metabox-product.php:117` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcfm-metabox.php:33` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcfm-metabox.php:42` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_max_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcfm-metabox.php:50` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_days_outstock)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcfm-metabox.php:59` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_max_days_outstock)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcfm-metabox.php:67` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_days_backorders)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcfm-metabox.php:76` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_max_days_backorders)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcfm-metabox.php:98` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcfm-metabox.php:103` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcfm-metabox.php:108` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcfm-metabox.php:113` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcfm-metabox.php:118` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcfm-metabox.php:123` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcfm-metabox.php:128` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcmarketplace-metabox.php:16` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcmarketplace-metabox.php:25` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_max_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcmarketplace-metabox.php:33` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_days_outstock)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcmarketplace-metabox.php:42` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_max_days_outstock)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcmarketplace-metabox.php:50` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_days_backorders)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcmarketplace-metabox.php:59` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_max_days_backorders)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcmarketplace-metabox.php:81` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcmarketplace-metabox.php:86` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcmarketplace-metabox.php:91` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcmarketplace-metabox.php:96` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcmarketplace-metabox.php:101` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcmarketplace-metabox.php:106` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/wcmarketplace-metabox.php:111` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_edw_disabled_days)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          estimated-delivery-for-woocommerce
Version:         2.0.0
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      57  FalsePositives(x-verified): 0
Root Cause:      update_option($option_name, isset($post_data[$option_name]) ? '1' : '0');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
