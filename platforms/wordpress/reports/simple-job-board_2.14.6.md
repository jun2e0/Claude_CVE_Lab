# Vulnerability Scan Report — `simple-job-board` v2.14.6

- Generated: 2026-12-09 11:33:43Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1d56cb3802ec8349cc98e88288260582888cfca633c74e22953e7ae0b42672db`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

> Knowledge base has 5 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-simple-job-board-admin-alerts.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_sjb_template_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_sjb_template_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-simple-job-board-ajax.php:76` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:process_applicant_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce, post_password
- **Rationale (cross-verification):** Authenticated ajax process_applicant_form() writes state with no capability/ownership check (guards=['nonce', 'post_password']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/class-simple-job-board-ajax.php:95` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in process_applicant_form (reach=AJAX-NOPRIV) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-simple-job-board-admin-alerts.php:475` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss_sjb_template_notice is [NO-GUARD | HIGH] with guard=wp_ajax_dismiss_sjb_template_notice and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          simple-job-board
Version:         2.14.6
Finding:         broken_access_control via authed-ajax:dismiss_sjb_template_notice
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_dismiss_sjb_template_notice -> dismiss_sjb_template_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
