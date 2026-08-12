# Vulnerability Scan Report — `idle-user-logout` v3.1

- Generated: 2026-08-12 08:29:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `57d6069e491855e7924251ce797833f051611fa8fe8111bba5bebdf5ece099f9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 2 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/admin/admin_menu.php:40` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/admin_menu.php
+++ b/inc/admin/admin_menu.php
@@ -40 +40 @@
+	            // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	            <a href="?page=iul-settings&tab=general_settings" class="nav-tab <?php echo $active_tab == 'general_settings' ? 'nav-tab-active' : ''; ?>">General Settings</a>
```

### 🟠 XSS — `inc/admin/admin_menu.php:41` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/admin_menu.php
+++ b/inc/admin/admin_menu.php
@@ -41 +41 @@
+	            // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	            <a href="?page=iul-settings&tab=idle_behavior" class="nav-tab <?php echo $active_tab == 'idle_behavior' ? 'nav-tab-active' : ''; ?>">Idle Behavior</a>
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/iul_actions.php:6` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:logout_idle_user`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in
- **Rationale (cross-verification):** Authenticated ajax logout_idle_user() writes state with no capability/ownership check (guards=['logged_in']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/iul_actions.php:7` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_user_time`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_user_time() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/iul_actions.php:86` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler logout_idle_user is [NO-GUARD | HIGH] with guard=wp_ajax_logout_idle_user and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/iul_actions.php:96` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler update_user_time is [NO-GUARD | HIGH] with guard=wp_ajax_update_user_time and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          idle-user-logout
Version:         3.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      <a href="?page=iul-settings&tab=general_settings" class="nav-tab <?php echo $act
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
