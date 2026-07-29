# Vulnerability Scan Report — `wp-settings` v2.9.0

- Generated: 2026-07-29 23:15:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8526dcae7d06340d2b1bc4e26eedcb1273107a29c58f6abe1285c96266a6d57e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `wp-settings.php:213` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-settings.php
+++ b/wp-settings.php
@@ -213 +213 @@
+            // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
             <a href="?page=wp-settings&tab=overview" class="nav-tab <?php echo $tab=='overview'?'nav-tab-active':''; ?>">Dashboard</a>
```

### 🟠 XSS — `wp-settings.php:214` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-settings.php
+++ b/wp-settings.php
@@ -214 +214 @@
+            // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
             <a href="?page=wp-settings&tab=db" class="nav-tab <?php echo $tab=='db'?'nav-tab-active':''; ?>">Database Insights</a>
```

---

```
======================================
Round Summary

Target:          wp-settings
Version:         2.9.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <a href="?page=wp-settings&tab=overview" class="nav-tab <?php echo $tab=='overvi
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
