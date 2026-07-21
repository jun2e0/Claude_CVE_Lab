# Vulnerability Scan Report — `wedevs-project-manager` v4.0.6

- Generated: 2026-07-20 16:31:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e298386f9b8aec33e934128313c17cfb31610e778a95b94e73da48b01bbb3eac`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `src/Pusher/Src/Controllers/Pusher_Controller.php:56` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Pusher/Src/Controllers/Pusher_Controller.php
+++ b/src/Pusher/Src/Controllers/Pusher_Controller.php
@@ -56 +56 @@
+// FIX: esc_html( $auth_response )   /* or esc_attr / wp_kses_post depending on context */
 echo $auth_response;
```

---

```
======================================
Round Summary

Target:          wedevs-project-manager
Version:         4.0.6
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo $auth_response;
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
