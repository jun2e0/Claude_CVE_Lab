# Vulnerability Scan Report — `contact-form-7-simple-recaptcha` v0.1.7

- Generated: 2026-07-24 14:15:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `27787b1dd0eb5b061e4d462ef44127d608b93f1e22ccc00ef8860ada267d1375`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `contact-form-7-simple-recaptcha.php:156` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/contact-form-7-simple-recaptcha.php
+++ b/contact-form-7-simple-recaptcha.php
@@ -156 +156 @@
+// FIX: use an allowlist; validate_file($admin_tab_file) and restrict to a known base dir
 require_once $admin_tab_file;
```

### 🔵 XSS — `contact-form-7-simple-recaptcha.php:147` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/contact-form-7-simple-recaptcha.php
+++ b/contact-form-7-simple-recaptcha.php
@@ -147 +147 @@
+                   // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
                    class="nav-tab <?php echo $tab == $tabKey ? 'nav-tab-active' : ''; ?>">
```

---

```
======================================
Round Summary

Target:          contact-form-7-simple-recaptcha
Version:         0.1.7
Finding:         lfi via include/require
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      require_once $admin_tab_file;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
