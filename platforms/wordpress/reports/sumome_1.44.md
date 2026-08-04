# Vulnerability Scan Report — `sumome` v1.44

- Generated: 2026-08-04 07:34:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2e8affcd36560c2654f9d9df8fd151cf8569035fda910583764ad9a2fd39640c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 2 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `views/statistics.php:25` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/views/statistics.php
+++ b/views/statistics.php
@@ -25 +25 @@
+                // FIX: esc_html( $_COOKIE['__smToken'] )   /* or esc_attr / wp_kses_post depending on context */
                 req.setRequestHeader('X-Sumo-Auth', '<?php print $_COOKIE['__smToken']?>');
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class_sumome.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sumome_hide_dashboard_overlay`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_sumome_hide_dashboard_overlay() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/statistics.php:15` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=sumome_site_id)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/statistics.php:25` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          sumome
Version:         1.44
Finding:         xss via print
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      req.setRequestHeader('X-Sumo-Auth', '<?php print $_COOKIE['__smToken']?>');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
