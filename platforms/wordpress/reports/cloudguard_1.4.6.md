# Vulnerability Scan Report — `cloudguard` v1.4.6

- Generated: 2026-08-10 11:27:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `00d31c80ec8dac90a6099b52132c1ad27290df760375ca0d953c8798620c4ac9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `cloudguard.php:196` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/cloudguard.php
+++ b/cloudguard.php
@@ -196 +196 @@
+	// FIX: esc_html( $_SERVER['HTTP_CF_IPCOUNTRY'] )   /* or esc_attr / wp_kses_post depending on context */
 	if (isset($_SERVER['HTTP_CF_IPCOUNTRY'])){ ?><p><?php _e('Your current location:', 'cloudguard'); ?> <?php echo strip_tags(strtoupper($_SERVER["HTTP_CF_IPCOUNTRY"])); ?></p><?php }
```

### 🟣 BROKEN_ACCESS_CONTROL — `cloudguard.php:492` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cloudguard_nag_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax cloudguard_nag_ajax_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          cloudguard
Version:         1.4.6
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      if (isset($_SERVER['HTTP_CF_IPCOUNTRY'])){ ?><p><?php _e('Your current location:
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
