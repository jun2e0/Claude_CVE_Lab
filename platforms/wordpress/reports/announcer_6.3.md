# Vulnerability Scan Report — `announcer` v6.3

- Generated: 2026-07-26 23:56:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5acd055ba147abcb64913b6c1a4d54c96e1cf512acc30394a24b7e288bcbc570`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/location-rules/index.php:301` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/location-rules/index.php
+++ b/includes/location-rules/index.php
@@ -301 +301 @@
+// FIX: esc_html( $isCheck )   /* or esc_attr / wp_kses_post depending on context */
 echo '<label><input type="checkbox" ' . $isCheck . ' value="' . $k . '"> ' . $v . '</label><br/>';
```

### 🔵 RCE — `includes/location-rules/index.php:288` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/location-rules/index.php
+++ b/includes/location-rules/index.php
@@ -288 +288 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $list ) + allowlist
             $list = call_user_func_array( $rules[ $rule_id ][ 'callback' ], array( 1, '' ) ); # Mode 1
```

---

```
======================================
Round Summary

Target:          announcer
Version:         6.3
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo '<label><input type="checkbox" ' . $isCheck . ' value="' . $k . '"> ' . $v 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
