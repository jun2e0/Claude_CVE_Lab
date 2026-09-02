# Vulnerability Scan Report — `image-regenerate-select-crop` v8.2.1

- Generated: 2026-09-02 23:51:48Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f2a8bc78878adb774a8b6565f9628d39af665570b8ba77fc705f9615affe52df`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 4 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `adons/images-seo/class-sirsc-images-seo.php:657` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler execute_bulk_rename is [NO-GUARD | HIGH] with guard=wp_ajax_sirsc_adon_is_execute_bulk_rename and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `adons/uploads-inspector/class-sirsc-uploads-inspector.php:437` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler execute_refresh is [NO-GUARD | HIGH] with guard=wp_ajax_sirsc_adon_ui_execute_refresh and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `adons/uploads-inspector/class-sirsc-uploads-inspector.php:418` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler execute_finalize is [NO-GUARD | HIGH] with guard=wp_ajax_sirsc_adon_ui_execute_finalize and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `adons/uploads-inspector/class-sirsc-uploads-inspector.php:547` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler execute_assess is [NO-GUARD | HIGH] with guard=wp_ajax_sirsc_adon_ui_execute_assess and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          image-regenerate-select-crop
Version:         8.2.1
Finding:         broken_access_control via fixed option / meta write
Status:          axis_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      update_option( 'sirsc_adons_is_bulk_rename', $option );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
