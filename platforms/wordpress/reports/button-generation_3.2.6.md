# Vulnerability Scan Report — `button-generation` v3.2.6

- Generated: 2026-08-06 04:44:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `af883e131a001599e24bded9fa8a2c06b8e9f0783cff8308256d4a17d5db6a79`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 4 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `classes/Admin/Settings.php:151` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/Admin/Settings.php
+++ b/classes/Admin/Settings.php
@@ -151 +151 @@
+// FIX: json_decode($param) OR unserialize($param, ['allowed_classes' => false])
 $param = ( ! empty( $result->param ) ) ? maybe_unserialize( $result->param ) : [];
```

### 🟡 DESERIALIZE — `public/class-wowp-public.php:57` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/class-wowp-public.php
+++ b/public/class-wowp-public.php
@@ -57 +57 @@
+// FIX: json_decode($param) OR unserialize($param, ['allowed_classes' => false])
 $param       = maybe_unserialize( $result->param );
```

### 🟣 BROKEN_ACCESS_CONTROL — `public/class-wowp-public.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:button_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler button_action() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `public/class-wowp-public.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:button_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax button_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/Update/UpdateDB.php:69` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wow_license_key_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/Update/UpdateDB.php:73` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wow_license_status_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `public/class-wowp-public.php:282` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `classes/Admin/AdminNotices.php:52` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler save_item is [ANY-LOGGED-IN? | HIGH] with guard=save-item and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          button-generation
Version:         3.2.6
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      $param = ( ! empty( $result->param ) ) ? maybe_unserialize( $result->param ) : [
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
