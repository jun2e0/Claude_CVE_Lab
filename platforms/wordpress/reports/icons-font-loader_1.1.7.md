# Vulnerability Scan Report — `icons-font-loader` v1.1.7

- Generated: 2026-09-01 05:38:52Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c5a3a1b0cd9d8db699671b760e691459e7dad51ba0f3134336065ccb9d5bd0a8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔶 FILE_UPLOAD — `includes/class-zip-uploader.php:126` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in upload (reach=FRONTEND) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `init.php:67` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler bifl_ajax_call is [ANY-LOGGED-IN? | HIGH] with guard=wp-rest and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ BROKEN_ACCESS_CONTROL — `init.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:bifl_ajax_call`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax bifl_ajax_call() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          icons-font-loader
Version:         1.1.7
Finding:         file_upload via NO-EXT-CHECK
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      no whitelist and no blacklist in this function
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
