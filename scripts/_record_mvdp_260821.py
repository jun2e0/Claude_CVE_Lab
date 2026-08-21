#!/usr/bin/env python3
"""Record the 3 dynamically-confirmed mVDP-round findings (2026-08-21) into the KB
with chaining conclusions and CVE due-diligence verdicts."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from rt.verifier import VerifiedFinding
from rt import kb, cvecheck

REPRO = {
    "wordpress": "6.8.x (lab)", "php": "8.x (lab)",
    "docker_image": "wordpress (rt_wordpress_wp)", "os": "linux/docker",
}

records = []

# ---- A: wordlift wl_validate_key subscriber API-key wipe (incomplete fix of CVE-2025-53582)
A = VerifiedFinding(
    plugin="wordlift", version="3.54.15",
    file="includes/class-wordlift-key-validation-service.php", line=149,
    vuln_class="broken_access_control",
    sink="wp_ajax_wl_validate_key -> validate_key() catch -> Wordlift_Configuration_Service::set_key('') -> update_option('wl_general_settings')",
    code="public function validate_key(){ ob_clean(); if(!isset($_POST['key'])){...} try{ $this->key_validation_request(sanitize_text_field(wp_unslash((string)$_POST['key']))); ...}catch(\\Exception $e){ Wordlift_Configuration_Service::get_instance()->set_key(''); ... } }  // NO check_ajax_referer / NO current_user_can; registered wp_ajax_ only (class-wordlift.php:1570)",
    engines=["engine1", "engine1-verify", "engine3"],
    agreement="finder+adversarial-verifier+dynamic",
    guards=["none: no nonce (2x phpcs:ignore NonceVerification.Missing), no current_user_can, wp_ajax_ only (any subscriber)"],
    verdict="confirmed", confidence="high",
    rationale=("Any authenticated subscriber can POST action=wl_validate_key with any invalid key; "
               "the remote key check throws (non-2xx / network error / wrong plan / wrong site) and the "
               "catch unconditionally runs set_key(''), clearing wl_general_settings[key]. Dynamically "
               "confirmed: subscriber (uid 145, manage_options=0, no nonce) wiped seeded key SEED-KEY-ADMIN-123 -> ''. "
               "Reproducible; no-cookie control returns 0/400 (floor = authenticated subscriber). "
               "Persistent config tampering / DoS of all plugin functionality until an admin re-enters the key."),
    severity_hint="medium",
    diff="+ if ( ! current_user_can('manage_options') ) wp_send_json_error('Insufficient permissions.',403);\n+ check_ajax_referer('wl_validate_key');  // same guard 3.54.5 added to ~9 sibling handlers but omitted here",
    verification=[{
        "method": "dynamic+escalation+chain",
        "result": "confirmed",
        "detail": ("Subscriber cookie POST /wp-admin/admin-ajax.php action=wl_validate_key&key=BOGUS -> "
                   "200 {success:true,data:{valid:false}}; wp option get wl_general_settings shows key='' (was SEED-KEY-ADMIN-123). "
                   "api.wordlift.io pinned to 127.0.0.1 (deterministic throw, zero third-party contact)."),
    }],
    dynamic={
        "verdict": "confirmed",
        "privilege": "subscriber",
        "steps": "seed key -> subscriber logged_in cookie -> admin-ajax POST -> option cleared -> reproduced 2x -> negative control (no cookie) = 0/400",
        "escalation_attempted": ("Chained toward arbitrary option-value control: NOT possible — the written value is a hardcoded "
                                 "empty string, attacker controls only the trigger, and set() only ever writes wl_general_settings. "
                                 "No privilege escalation to admin and no RCE. Impact stays config-wipe / persistent DoS at subscriber "
                                 "privilege; can be combined with the unauth dashboard-sync routes (separate defect) on food-kg sites."),
    },
    source="$_POST['key'] (admin-ajax, subscriber)",
)
records.append((A, dict(installs=400, cvss=5.4, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L",
                        cwe="CWE-862", venue="Patchstack (mVDP) + WPScan",
                        precondition="none (default install; any subscriber account)"),
                dict(verdict="incomplete_fix", cve="CVE-2025-53582", depth="source",
                     evidence=("Diffed wordlift 3.54.4 vs 3.54.5 (the CVE-2025-53582 patch): 3.54.5 added "
                               "`if(!current_user_can('manage_options')) wp_send_json_error('Insufficient permissions.',403)` to ~9 sibling "
                               "AJAX handlers (video-key-validation, ttl-cache-cleaner, templates, debug, mapping, file-cache, related-posts, "
                               "dashboard-latest-news, core-entity-api). class-wordlift-key-validation-service.php (wl_validate_key) is "
                               "BYTE-IDENTICAL md5 b3726c8... across 3.54.4/3.54.5 — the patch OVERLOOKED it. Still unguarded in latest 3.54.15 "
                               "(dynamically exploited). => incomplete fix of CVE-2025-53582: same class/fix pattern, overlooked sibling handler."))))

# ---- B: wordlift unauth dashboard synchronization REST routes (probably new; food-kg gated)
B = VerifiedFinding(
    plugin="wordlift", version="3.54.15",
    file="modules/dashboard/includes/Synchronization/Rest_Controller.php", line=33,
    vuln_class="broken_access_control",
    sink="register_rest_route('wl-dashboard/v1','/synchronizations', permission_callback=>'__return_true') for POST create_sync / GET list_syncs / DELETE delete_syncs",
    code="POST/GET/DELETE /wl-dashboard/v1/synchronizations all use permission_callback => '__return_true'; create_sync()->Synchronization_Service::create() enqueues as_enqueue_async_action('wl_dashboard__synchronization'); delete_syncs()->delete_option('_wl_dashboard__synchronization')",
    engines=["engine1", "engine1-verify", "engine3"],
    agreement="finder+adversarial-verifier+dynamic",
    guards=["none: permission_callback __return_true on all three verbs; no nonce, no capability, no ownership"],
    verdict="confirmed", confidence="high",
    rationale=("Unauthenticated attacker can trigger a full site-content synchronization job (resource/quota abuse on the owner's "
               "WordLift key), wipe the sync-state option, and read sync progress. DELETE wipes the option that the concurrency "
               "guard reads, so DELETE+POST loops defeat the 409 brake => repeatable job spam. Dynamically confirmed all three verbs "
               "unauthenticated."),
    severity_hint="medium",
    diff="- 'permission_callback' => '__return_true'\n+ 'permission_callback' => function(){ return current_user_can('manage_options'); }",
    verification=[{
        "method": "dynamic+escalation+chain",
        "result": "confirmed",
        "detail": ("Unauth GET -> 200 {items:[]} (progress disclosure); unauth POST -> 200 {total:122,is_running:true}, option written + 1 pending "
                   "action-scheduler 'wl_dashboard__synchronization'; unauth DELETE -> 200, option deleted; POST again -> fresh 200 (concurrency guard "
                   "bypassed). All with credentials omitted."),
    }],
    dynamic={
        "verdict": "confirmed",
        "privilege": "unauthenticated",
        "steps": "force food-kg flag (mu-plugin, substitutes for the WordLift account gate) -> curl unauth GET/POST/DELETE -> option + action-scheduler state inspected",
        "escalation_attempted": ("Chained toward data compromise / RCE: NOT reached — the routes only enqueue a sync job, wipe/read the sync-state "
                                 "option, and disclose progress; no injection, no arbitrary option-value control, no auth material exposed. Impact "
                                 "remains unauth resource abuse + integrity (sync-state wipe) + minor info disclosure. Repeatable spam via the "
                                 "DELETE->POST concurrency-guard bypass is the strongest available escalation."),
    },
    source="unauthenticated REST (wl-dashboard/v1/synchronizations)",
)
records.append((B, dict(installs=400, cvss=5.3, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
                        cwe="CWE-862", venue="Patchstack (mVDP) + WPScan",
                        precondition=("EXPLOITABLE ONLY on sites where the dashboard module is loaded, i.e. apply_filters('wl_feature__enable__food-kg') "
                                      "OR 'wl_feature__enable__gardening-kg' is true. Both default FALSE and are set from the WordLift API response per the "
                                      "owner's food-kg/gardening-kg subscription network — the attacker cannot set them. Affected population = food-kg/gardening-kg "
                                      "WordLift sites. Forced via mu-plugin in the lab to substitute for that account gate; grants no attacker privilege.")),
                dict(verdict="probably_new", cve="", depth="source",
                     evidence=("Searched NVD/Patchstack/Wordfence/WPScan: the 3 known wordlift advisories (XSS <=3.54.5, BAC/CVE-2025-53582 <=3.54.4, "
                               "settings-update/CVE-2025-30624 <=3.54.0) name AJAX actions, none name a REST route. The wl-dashboard synchronizations "
                               "controller carries __return_true x3 UNCHANGED across 3.54.4/3.54.5/3.54.15 (never patched). No advisory matches; no-hit is a "
                               "weak negative — human confirms before submission."))))

# ---- C: solr-power unauthenticated Solr filter-query injection via facet[] array key (probably new)
C = VerifiedFinding(
    plugin="solr-power", version="2.6.0",
    file="includes/class-solrpower-wp-query.php", line=540,
    vuln_class="solr_injection",
    sink="parse_facets(): $return[] = $facet_name . ':(' . implode(' OR ',$fq) . ')'  -> SolrPower_Api::master_query() createFilterQuery('searchfq')->setQuery($fq)  [attacker-controlled array KEY concatenated raw]",
    code="$facets = filter_input(INPUT_GET,'facet',FILTER_SANITIZE_FULL_SPECIAL_CHARS,FILTER_REQUIRE_ARRAY);  // sanitizes VALUES only, NOT array keys\nforeach($facets as $facet_name=>$facet_arr){ ... $return[] = $facet_name.':('.implode(' OR ',$fq).')'; }  // $facet_name (attacker key) raw/unescaped; only values htmlspecialchars-quoted",
    engines=["engine1", "engine1-verify", "engine3"],
    agreement="finder+adversarial-verifier+dynamic",
    guards=["none: no check_ajax_referer/nonce/current_user_can/is_user_logged_in on the front-end search or nopriv AJAX path; only facet VALUES escaped, KEY raw"],
    verdict="confirmed", confidence="high",
    rationale=("Unauthenticated attacker controls the Solr filter query via the facet[] array KEY (PHP's FILTER_REQUIRE_ARRAY sanitizes "
               "values not keys; the key is concatenated raw into the Solr fq). Dynamically confirmed the constructed fq echoes the raw key: "
               "foo) -> 'foo):(\"y\")' (parse error proof), '*:* OR x' -> '*:* OR x:(\"y\")' (match-all widen), '{!lucene}post_status:draft' -> "
               "localparams injected raw. Enables Solr query manipulation -> potential disclosure of indexed non-public documents and query DoS. "
               "Injection primitive proven; end-to-end data-exfil not demonstrated (no Solr backend stood up)."),
    severity_hint="medium",
    diff="- $return[] = $facet_name . ':(' . implode(' OR ',$fq) . ')';\n+ $safe_field = preg_replace('/[^A-Za-z0-9_]/','',$facet_name);  // or whitelist against indexed field names; Solr-escape\n+ $return[] = $safe_field . ':(' . implode(' OR ',$fq) . ')';",
    verification=[{
        "method": "dynamic+escalation+chain",
        "result": "confirmed",
        "detail": ("Unauth HTTP GET drove parse_facets() (real filter_input path) with crafted facet[] keys; captured CONSTRUCTED_FQ. "
                   "Baseline facet[post_type][0]=post -> post_type:(\"post\"). Injections foo) / *:* OR x / {!lucene}post_status:draft all landed "
                   "in the fq verbatim (only values quoted). PANTHEON_INDEX_HOST/PORT set (plugin's Pantheon env) so classes load."),
    }],
    dynamic={
        "verdict": "confirmed",
        "privilege": "unauthenticated",
        "steps": "putenv PANTHEON_INDEX_HOST/PORT (plugin's normal Pantheon runtime) -> unauth GET /?rt_solr_probe=1&facet[<inject>][0]=y -> CONSTRUCTED_FQ shows raw key",
        "escalation_attempted": ("Chained toward concrete data exposure: the fq-injection primitive can inject field selectors, wildcards (*:*), "
                                 "boolean/negation, and Solr localparams {!...}; on a connected Solr with indexed private/draft docs this can surface "
                                 "non-public content (post_status is indexed) or cause query DoS. Full exfil NOT demonstrated end-to-end in the lab "
                                 "(no Solr backend stood up) — the injection primitive is proven, the confidentiality impact is code-plausible but "
                                 "un-demonstrated. Venue: WPScan for the injection; mVDP info-disclosure requires the data-exposure demo."),
    },
    source="$_GET facet[] array KEY (front-end search + wp_ajax_nopriv_solr_search)",
)
records.append((C, dict(installs=100, cvss=6.1, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:L",
                        cwe="CWE-943 (Improper Neutralization in a Data Query Logic)", venue="WPScan (+ Patchstack mVDP if data-exposure demonstrated)",
                        precondition=("Query path loads ONLY when solr-power's Pantheon runtime env is present (getenv PANTHEON_INDEX_HOST and "
                                      "PANTHEON_INDEX_PORT set) AND Solr is connected (ping!==false) — the plugin's intended deployment. Off such installs "
                                      "the plugin self-deactivates and the code path does not run.")),
                dict(verdict="probably_new", cve="", depth="source",
                     evidence=("Searched NVD/Patchstack/Wordfence/WPScan for solr-power / 'Solr Power' facet injection: no matching CVE. solr-power 2.6.0 is "
                               "latest (2024-12-09). Patchstack runs an mVDP program for it but lists no facet/query-injection entry. Read latest source; the "
                               "raw-key concat has no guard. No-hit is a weak negative — human confirms before submission."))))

for vf, ctx, dd in records:
    fp = vf.fingerprint()
    action = kb.record(vf, context={**REPRO, **ctx})
    r = cvecheck.record(fp, verdict=dd["verdict"], evidence=dd["evidence"], cve=dd.get("cve", ""), depth=dd["depth"])
    print(f"[{vf.plugin}] {vf.file}:{vf.line}  id={fp}  kb={action}  cve-dd={r} ({dd['verdict']} {dd.get('cve','')})")
print("done.")
