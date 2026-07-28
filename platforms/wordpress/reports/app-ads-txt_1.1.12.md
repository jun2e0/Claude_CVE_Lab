# Vulnerability Scan Report — `app-ads-txt` v1.1.12

- Generated: 2026-07-28 04:45:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4562c3355be440f99aada0fa2abd897e8c2c33ea49d9ad1d42685664c40996d9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `app-ads-txt-admin.php:177` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/app-ads-txt-admin.php
+++ b/app-ads-txt-admin.php
@@ -177 +177 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         echo ( $active_tab == 'adtm-settings' ? 'nav-tab-active' : '' );
```

### 🟠 XSS — `app-ads-txt-admin.php:184` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/app-ads-txt-admin.php
+++ b/app-ads-txt-admin.php
@@ -184 +184 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         echo ( $active_tab == 'adtm-faq' ? 'nav-tab-active' : '' );
```

### 🟠 XSS — `app-ads-txt-admin.php:191` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/app-ads-txt-admin.php
+++ b/app-ads-txt-admin.php
@@ -191 +191 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         echo ( $active_tab == 'adtm-recs' ? 'nav-tab-active' : '' );
```

---

```
======================================
Round Summary

Target:          app-ads-txt
Version:         1.1.12
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      echo ( $active_tab == 'adtm-settings' ? 'nav-tab-active' : '' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
