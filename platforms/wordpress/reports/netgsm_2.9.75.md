# Vulnerability Scan Report — `netgsm` v2.9.75

- Generated: 2026-07-29 05:42:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `417b12a6c8c4909d100b3010686a4c7f30ea3933f1b7c2cacf1067bfcef30a3f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `index.php:1576` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -1576 +1576 @@
+                    // FIX: esc_html( $_POST['first_name'] )   /* or esc_attr / wp_kses_post depending on context */
                     value="<?php echo esc_html_e(@$_POST['first_name']) ?>" required /></label>
```

### 🟠 XSS — `index.php:1582` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -1582 +1582 @@
+                    // FIX: esc_html( $_POST['last_name'] )   /* or esc_attr / wp_kses_post depending on context */
                     value="<?php echo esc_html_e(@$_POST['last_name']) ?>" required /></label>
```

### 🟠 XSS — `index.php:1591` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -1591 +1591 @@
+                            // FIX: esc_html( $_POST['billing_phone'] )   /* or esc_attr / wp_kses_post depending on context */
                             } ?><?php echo esc_html_e(@$_POST['billing_phone']) ?>" required />
```

### 🟣 BROKEN_ACCESS_CONTROL — `index.php:1479` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:netgsm_netasistanticket`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. unauth-ajax handler netgsm_netasistanticket() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `index.php:1850` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:netgsm_sendtf2SMS`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler netgsm_sendtf2SMS() reads/renders post content or meta, writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `index.php:1480` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:netgsm_netasistanticket`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax netgsm_netasistanticket() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `index.php:1718` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:netgsm_sendtf2SMS`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax netgsm_sendtf2SMS() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          netgsm
Version:         2.9.75
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      value="<?php echo esc_html_e(@$_POST['first_name']) ?>" required /></label>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
