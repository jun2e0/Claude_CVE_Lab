#!/usr/bin/env python3
"""Close remaining UNREAD candidates from R2 with reasons drawn from the subagent verdicts."""
from __future__ import annotations
import sys
sys.stdout.reconfigure(encoding='utf-8', errors='replace', line_buffering=True)

from scripts.rt import kb

# For libro same-file:line entries at :184 (options_write, POI variants), mark them as duplicate_of the confirmed one.
# For :183 same-line entries, they are the sibling save on the same handler with the same defect → also duplicates.
LIBRO_CONFIRMED_ID = '3ca4ec2721c1e8d6'

DUPES = [
    ('libro-de-reclamaciones-y-quejas', 'libro_admin.php', 183, 'php_object_injection', 'Same rt_libro_lrq_submenu_settings_general() handler as the CSRF→Stored XSS confirmed at :184. options_write engine relabels; not a distinct POI: the stored option is treated as a scalar URL string, no maybe_unserialize is applied on read at libro_shortcode.php:380 (raw echo into href).'),
    ('libro-de-reclamaciones-y-quejas', 'libro_admin.php', 184, 'php_object_injection', 'Same handler as confirmed CSRF→Stored XSS. axis poi tagging is spurious: the sink stores a scalar URL; the read path uses raw echo, not maybe_unserialize. No POI primitive.'),
    ('libro-de-reclamaciones-y-quejas', 'libro_admin.php', 183, 'options_write', 'Same defect as CONFIRMED CSRF→Stored XSS at :184 (paired sibling save call for libro_setting_page). F-2: one report/patch covers both.'),
    ('libro-de-reclamaciones-y-quejas', 'libro_admin.php', 184, 'options_write', 'Different vuln_class label for the exact defect CONFIRMED at :184 (CSRF→Stored XSS). Same code line, same fix. F-2 duplicate.'),
]

# For libro's two nopriv AJAX handlers rt-libro-reclamaciones.php:39/:41 (rt_libro_load_provincias_front / _distrito_front)
# the R2 agent flagged them but did NOT surface a submittable issue (the handlers are ubigeo lookups depending on the external
# ubigeo-peru plugin; without that, the handlers are also non-functional). Close as manual-FP with that explanation.
FPS = [
    ('libro-de-reclamaciones-y-quejas', 'rt-libro-reclamaciones.php', 39,
     'R2 agent: unauth AJAX rt_libro_load_provincias_front is a ubigeo lookup wrapper depending on the external ubigeo-peru plugin. Without ubigeo, handler is not reachable; with it, only a public departamento→provincia mapping is exposed — public reference data, no PII/state change. No submittable finding.'),
    ('libro-de-reclamaciones-y-quejas', 'rt-libro-reclamaciones.php', 41,
     'R2 agent: unauth AJAX rt_libro_load_distrito_front is a ubigeo lookup wrapper; public reference data only. No submittable finding.'),
    ('libro-de-reclamaciones-y-quejas', 'libro_admin.php', 263,
     'R2 agent: admin reflected XSS at :263 — cap-gated (manage_options in enclosing callback). Admin-only reflected XSS is Patchstack out-of-scope and low-value.'),
    ('libro-de-reclamaciones-y-quejas', 'libro_admin.php', 264,
     'R2 agent: same class as :263 — cap-gated admin reflected XSS. Out of scope.'),
    # wc-variations 2 → agent verified FP: option NAMES are hardcoded constants, not attacker-controlled
    ('wc-variations-as-single-product', 'includes/class-woo-variations-as-single-product-insights.php', 161,
     'R2 agent verified FP: engine7 nonce axis HOT lead. handle_optin uses hardcoded option name (class property $plugin_prefix=wvasp plus literal suffix) and literal yes/no/time() values — NOT attacker-controlled option name or value. insights_nonce is minted only inside a manage_options screen.'),
    ('wc-variations-as-single-product', 'includes/class-woo-variations-as-single-product-insights.php', 174,
     'R2 agent verified FP: same shape as handle_optin (:161) — hardcoded option name/value, admin-scope nonce mint. Not attacker-controlled.'),
    # ipanorama 2 → agent verified FP: FILTER_SANITIZE_NUMBER_INT reduces to [0-9+-] in unquoted numeric context
    ('ipanorama-360-virtual-tour-builder-lite', 'includes/list-table-items.php', 683,
     'R2 agent verified FP: engine7 SQLi axis HOT lead. $author/$editor pass through FILTER_SANITIZE_NUMBER_INT before hitting the unprepared query, restricting the value to [0-9+-]; unquoted numeric context cannot be exploited with only those characters (no space/quote/keyword/comment/subquery).'),
    ('ipanorama-360-virtual-tour-builder-lite', 'includes/list-table-items.php', 684,
     'R2 agent verified FP: same axis-sqli row for adjacent line; same FILTER_SANITIZE_NUMBER_INT reasoning.'),
    # quick-whatsapp remaining 6 (same defect family already closed for 13)
    ('quick-whatsapp', 'form.php', 630, 'Same manage_options-gated settings save family as the 13 form.php rows already closed (R2 agent verdict)'),
    ('quick-whatsapp', 'form.php', 651, 'Same family.'),
    ('quick-whatsapp', 'form.php', 707, 'Same family.'),
    ('quick-whatsapp', 'form.php', 708, 'Same family.'),
    ('quick-whatsapp', 'form.php', 721, 'Same family.'),
    ('quick-whatsapp', 'form.php', 787, 'Same family.'),
]

for slug, f, ln, cls, reason in DUPES:
    # Find the matching candidate id for this (slug, file, line, vuln_class) so we can mark it duplicate_of the confirmed
    import glob, json
    matched = None
    for path in glob.glob('platforms/wordpress/knowledge/findings/*.json'):
        try:
            d = json.load(open(path, encoding='utf-8'))
        except: continue
        if d.get('target') == slug and d.get('file') == f and d.get('line') == ln and d.get('vuln_class','').lower() == cls.lower():
            matched = d.get('id'); break
    if matched:
        r = kb.mark_duplicate_of(matched, LIBRO_CONFIRMED_ID, reason)
        print(f"[dup] {slug} {f}:{ln} [{cls}] {matched} -> {r}")
    else:
        # fall back to manual_fp with the reason
        kb.mark_manual_fp(slug, f, ln, f"[same-defect-as-{LIBRO_CONFIRMED_ID}] {reason}")
        print(f"[fp-fallback] {slug} {f}:{ln} [{cls}] (no matching id) -> manual_fp")

for slug, f, ln, reason in FPS:
    kb.mark_manual_fp(slug, f, ln, reason)
    print(f"[fp] {slug} @ {f}:{ln}")
