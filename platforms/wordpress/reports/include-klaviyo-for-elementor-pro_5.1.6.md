# Vulnerability Scan Report — `include-klaviyo-for-elementor-pro` v5.1.6

- Generated: 2026-09-18 00:29:17Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4f881642a4a47c1af7d478467a2ac62fb24fd417007f84d2bb3ab8eec5fef954`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `include-elementor-klaviyo.php:169` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/include-elementor-klaviyo.php
+++ b/include-elementor-klaviyo.php
@@ -169 +169 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'tho-klaviyo-isdismiss', $isdismiss );
```

### 🟣 BROKEN_ACCESS_CONTROL — `include-elementor-klaviyo.php:166` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:update_dismiss_status`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler update_dismiss_status_ajax() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `include-elementor-klaviyo.php:165` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_dismiss_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_dismiss_status_ajax() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          include-klaviyo-for-elementor-pro
Version:         5.1.6
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      update_option( 'tho-klaviyo-isdismiss', $isdismiss );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
