# Vulnerability Scan Report — `wpdiscuz` v7.6.59

- Generated: 2026-07-24 12:16:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `53fa313933f6f257af50504889db1e9d936fa3746452a78e74cffba22276a353`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🔵 LFI — `options/class.WpdiscuzOptions.php:1990` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/options/class.WpdiscuzOptions.php
+++ b/options/class.WpdiscuzOptions.php
@@ -1990 +1990 @@
+                        // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
                         if ($data = file_get_contents($file["tmp_name"])) {
```

### 🔵 LFI — `options/class.WpdiscuzOptions.php:2008` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/options/class.WpdiscuzOptions.php
+++ b/options/class.WpdiscuzOptions.php
@@ -2008 +2008 @@
+                        // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
                         if ($data = file_get_contents($file["tmp_name"])) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `utils/class.WpdiscuzHelperAjax.php:68` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpdUserRate`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler userRate() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `utils/class.WpdiscuzHelperAjax.php:67` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdUserRate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax userRate() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wpdiscuz
Version:         7.6.59
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      if ($data = file_get_contents($file["tmp_name"])) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
