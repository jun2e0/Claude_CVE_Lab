# Vulnerability Scan Report — `coschedule-by-todaymade` v3.4.2

- Generated: 2026-07-27 05:18:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ffa9aebad8c10dc2ebf9f353c0cc9cacb249762dbd5b7ddca2e89314b56d3d14`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟣 authz_review | 6 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 RCE — `tm-scheduler.php:1073` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/tm-scheduler.php
+++ b/tm-scheduler.php
@@ -1073 +1073 @@
+                    // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $out ) + allowlist
                     $out = call_user_func_array( array( $this, $func ), $args );
```

### 🟠 RCE — `tm-scheduler.php:1075` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/tm-scheduler.php
+++ b/tm-scheduler.php
@@ -1075 +1075 @@
+                    // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $out ) + allowlist
                     $out = call_user_func_array( $func, $args );
```

### ⚪ RCE — `tm-scheduler.php:1255` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/tm-scheduler.php
+++ b/tm-scheduler.php
@@ -1255 +1255 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $out ) + allowlist
             $out = call_user_func_array( 'get_posts', $args );
```

### 🟣 BROKEN_ACCESS_CONTROL — `tm-scheduler.php:218` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tm_aj_set_custom_post_types`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler tm_aj_set_custom_post_types() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `tm-scheduler.php:222` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tm_aj_action`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler tm_aj_action() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `tm-scheduler.php:226` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tm_aj_deactivation`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler tm_aj_deactivation() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `tm-scheduler.php:217` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tm_aj_set_custom_post_types`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tm_aj_set_custom_post_types() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `tm-scheduler.php:221` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tm_aj_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tm_aj_action() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `tm-scheduler.php:225` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tm_aj_deactivation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tm_aj_deactivation() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          coschedule-by-todaymade
Version:         3.4.2
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      $out = call_user_func_array( array( $this, $func ), $args );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
