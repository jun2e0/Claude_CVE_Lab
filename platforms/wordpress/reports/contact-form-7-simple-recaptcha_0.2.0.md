# Vulnerability Scan Report — `contact-form-7-simple-recaptcha` v0.2.0

- Generated: 2026-12-09 10:55:58Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `51f6cad497f97af721337ef05a23cc99d2cf52ab502b4f758133a77d47e18802`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 1 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 LFI — `contact-form-7-simple-recaptcha.php:191` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/contact-form-7-simple-recaptcha.php
+++ b/contact-form-7-simple-recaptcha.php
@@ -191 +191 @@
+// FIX: use an allowlist; validate_file($admin_tab_file) and restrict to a known base dir
 require_once $admin_tab_file;
```

### 🔵 XSS — `contact-form-7-simple-recaptcha.php:182` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/contact-form-7-simple-recaptcha.php
+++ b/contact-form-7-simple-recaptcha.php
@@ -182 +182 @@
+                   // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
                    class="nav-tab <?php echo $tab == $tabKey ? 'nav-tab-active' : ''; ?>">
```

---

```
======================================
Round Summary

Target:          contact-form-7-simple-recaptcha
Version:         0.2.0
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      require_once $admin_tab_file;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
