# Vulnerability Scan Report — `wpmbytplayer` v3.3.8

- Generated: 2026-08-04 05:56:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0c7781d498908f666a6f0494cd062bd52915c4ef9dc975c1a2dac52d7f937989`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `mbYTPlayer.php:533` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/mbYTPlayer.php
+++ b/mbYTPlayer.php
@@ -533 +533 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option('mbYTPlayer_is_active', $activate);
```

### 🟣 BROKEN_ACCESS_CONTROL — `mbYTPlayer.php:529` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mbytp_activate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax mbYTPlayer_activate() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wpmbytplayer
Version:         3.3.8
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_option('mbYTPlayer_is_active', $activate);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
