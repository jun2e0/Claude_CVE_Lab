# Vulnerability Scan Report — `auth0` v4.6.2

- Generated: 2026-08-12 01:55:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f71986c7a00d1cdd85c36285ae8a9a5c8ee26de364fd370ff3363ccb7c78f619`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `lib/WP_Auth0_Lock.php:239` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $specialSettings)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/WP_Auth0_Lock.php
+++ b/lib/WP_Auth0_Lock.php
@@ -239 +239 @@
+// FIX: use an allowlist; validate_file($login_tpl) and restrict to a known base dir
 require $login_tpl;
```

### 🔶 PHP_OBJECT_INJECTION — `lib/token-verifier/WP_Auth0_JwksFetcher.php:88` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `WP_Auth0.php:738` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WP_Auth0.php
+++ b/WP_Auth0.php
@@ -738 +738 @@
+		// FIX: esc_html( $_REQUEST['wle'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo wp_kses(sprintf('<input type="hidden" name="wle" value="%s" />', esc_attr(wp_unslash($_REQUEST['wle']))), ['input' => ['type' => true, 'name' => true, 'value' => true]]);
```

---

```
======================================
Round Summary

Target:          auth0
Version:         4.6.2
Finding:         lfi via include/require
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      require $login_tpl;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
