# Vulnerability Scan Report — `luckywp-scripts-control` v1.2.5

- Generated: 2026-09-02 23:52:08Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a3398292717004102c5815834c3ef54ebee6ea764100263505b20d74c8f9eefd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `core/wp/Settings.php:403` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/wp/Settings.php
+++ b/core/wp/Settings.php
@@ -403 +403 @@
+            // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<a href="?page=' . $_GET['page'] . '&tab=' . $group['name'] . '" class="nav-tab' . ($group['name'] == $currentGroup['name'] ? ' nav-tab-active' : '') . '">' . $group['label'] . '</a>';
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/controllers/ItemController.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lwpsc_delete_item`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax ajaxDeleteItem() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          luckywp-scripts-control
Version:         1.2.5
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo '<a href="?page=' . $_GET['page'] . '&tab=' . $group['name'] . '" class="na
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
