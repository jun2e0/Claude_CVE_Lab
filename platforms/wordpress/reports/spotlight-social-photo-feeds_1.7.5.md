# Vulnerability Scan Report — `spotlight-social-photo-feeds` v1.7.5

- Generated: 2026-07-24 11:01:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `84af84151e3a092f020b210cd3c4777b8bd3c0f3bf5e70154d66c0b5524ed1d9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `src/core/Actions/AuthCallbackListener.php:136` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches short_echo

**Suggested fix (diff):**

```diff
--- a/src/core/Actions/AuthCallbackListener.php
+++ b/src/core/Actions/AuthCallbackListener.php
@@ -136 +136 @@
+// FIX: esc_html( $accountId )   /* or esc_attr / wp_kses_post depending on context */
 window.opener.SliAccountManagerState.connectedId = <?= $accountId ?? 'null' ?>;
```

---

```
======================================
Round Summary

Target:          spotlight-social-photo-feeds
Version:         1.7.5
Finding:         xss via short_echo
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      window.opener.SliAccountManagerState.connectedId = <?= $accountId ?? 'null' ?>;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
