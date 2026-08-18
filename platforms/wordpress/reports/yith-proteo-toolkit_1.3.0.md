# Vulnerability Scan Report — `yith-proteo-toolkit` v1.3.0

- Generated: 2026-08-18 07:41:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `df3e621c329034a53363ac990fdefaafca8368e2128f05105bb40294e7c80ffd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-yith-proteo-toolkit-modules.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yith_proteo_toolkit_module_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_module_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/testimonials-module/post-types/class-proteo-testimonials-metabox.php:307` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ BROKEN_ACCESS_CONTROL — `includes/third-party/importer/class-yith-proteo-wizard.php:244` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:wizard_child_theme`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('third-party'), not plugin-authored attack surface. Authenticated ajax generate_child() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/third-party/importer/class-yith-proteo-wizard.php:1288` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('third-party'), not plugin-authored attack surface. axis nonce: handler generate_child is [NO-GUARD | CRITICAL] with guard=wp_ajax_wizard_child_theme and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          yith-proteo-toolkit
Version:         1.3.0
Finding:         broken_access_control via authed-ajax:yith_proteo_toolkit_module_save
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      wp_ajax_yith_proteo_toolkit_module_save -> save_module_ajax()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
