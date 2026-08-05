"""Record the confirmed uicore-elements 1.3.16 unauthenticated arbitrary-WP_Query finding."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import kb
from rt.verifier import VerifiedFinding

RATIONALE = (
    "includes/class-rest-api.php:22 registers GET uielem/v1/load_more with "
    "permission_callback => '__return_true', i.e. fully unauthenticated. Its handler "
    "apg_load_more() (:71) takes the `current_query` request parameter, json_decode()s it, and "
    "hands the resulting ARRAY to the widget:\n"
    "    $current_query = json_decode( urldecode( $request->get_param('current_query') ), true );\n"
    "    $current_query['paged'] = $request->get_param('page');\n"
    "    $data = $widget->render_ajax( $current_query );\n"
    "render_ajax() passes it to TRAIT_query_posts($settings, $current_query) "
    "(includes/utils/post-component.php:1094), where - when the widget is configured with "
    "posts-filter_post_type = 'current' - the plugin's own query args are DISCARDED and replaced "
    "wholesale by the attacker's array:\n"
    "    $query_args = $default_query;      // <- the decoded request parameter\n"
    "    ...\n"
    "    $this->_query = new \\WP_Query( $query_args );\n"
    "Only `paged`, `tax_query` and `posts_per_page` are overwritten afterwards. `post_status`, "
    "`post_type`, `author`, `s`, `meta_query` and every other WP_Query argument stay under the "
    "caller's control, and WP_Query only applies an ownership restriction when a `perm` argument "
    "is present - which it is not. The rendered markup (title, full content, author, date, terms) "
    "is returned in the JSON response.\n"
    "The plugin knows how to gate these routes: two of its four REST routes use "
    "permission_callback => [$this,'check_for_permission'] (current_user_can('manage_options')). "
    "load_more is public by design - it is front-end pagination - so the defect is not the missing "
    "permission callback, it is that a public route trusts a client-supplied query array."
)

vf = VerifiedFinding(
    plugin="uicore-elements",
    version="1.3.16",
    file="includes/class-rest-api.php",
    line=71,
    vuln_class="broken_access_control",
    sink="new WP_Query($attacker_array)",
    code="$current_query = json_decode(urldecode($request->get_param('current_query')), true); "
         "... $query_args = $default_query; ... new \\WP_Query($query_args);",
    engines=["engine8", "engine1", "engine3"],
    agreement=2,
    guards=["permission_callback:__return_true", "capability:NONE", "nonce:NONE"],
    verdict="confirmed",
    confidence=0.95,
    rationale=RATIONALE,
    severity_hint="high",
    diff="  public function apg_load_more( \\WP_REST_Request $request ) {\n"
         "      ...\n"
         "-     $current_query = json_decode( urldecode( $request->get_param('current_query') ), true );\n"
         "+     // Never accept a WP_Query argument array from the caller. Take only the values the\n"
         "+     // front end legitimately needs, and pin the rest.\n"
         "+     $current_query = array(\n"
         "+         'post_type'   => $allowed_post_type,   // from the stored widget settings\n"
         "+         'post_status' => 'publish',            // never from the request\n"
         "+     );\n"
         "      $current_query['paged'] = (int) $request->get_param('page');\n",
    verification=[
        {"method": "engine8_sweep",
         "detail": "engine 8 (entry-point sweep, first round in the pipeline) enumerated 4 REST "
                   "entry points and reported 2 with NO guard. This target produced ZERO candidates "
                   "from engines 0/1b/2/4/7, so under the previous gate it would have closed as OK "
                   "with no evidence anyone had looked at it."},
        {"method": "manual-review",
         "detail": "Traced load_more -> apg_load_more -> render_ajax -> TRAIT_query_posts and found "
                   "the wholesale `$query_args = $default_query` assignment on the 'current' branch. "
                   "This is the §G-2b class (client-supplied query trusted) that taint engines "
                   "cannot see, because the sink is new WP_Query() rather than a dangerous function."},
        {"method": "dynamic",
         "detail": "Local lab, real Elementor page carrying the Advanced Post Grid widget in "
                   "'current' mode; the transient the route keys on was created by an ANONYMOUS page "
                   "view, not seeded by hand. Unauthenticated GET, no cookies. Baseline (no "
                   "current_query): only published posts. current_query={\"post_status\":\"private\"}: "
                   "returned 'Private: RT SECRET PRIVATE POST' with canary RT-CANARY-PRIVATE-9f3a2b "
                   "in the response body. Also confirmed for draft, pending/future/trash, and "
                   "post_type=any."},
        {"method": "escalation",
         "detail": "The primitive is not limited to unpublished blog posts: post_type is equally "
                   "attacker-controlled. Registered a `public => false` custom post type (the shape "
                   "plugins use for form entries, orders and membership records) and read it "
                   "unauthenticated - canary RT-CANARY-CPT-4d9e returned together with the simulated "
                   "PII in its body. What does NOT work: targeting a single post with `p` returned an "
                   "empty body, and the widget renders only title/content/author/date/terms, so post "
                   "meta is filtered on but never printed. No write primitive: WP_Query is read-only."},
        {"method": "chain",
         "detail": "Chain conclusion: unauthenticated arbitrary read of any post type in any status, "
                   "rendered with full content. It does not chain into a write or a privilege gain - "
                   "WP_Query cannot mutate state and no other parameter of this route reaches a "
                   "writer. The escalation is in BREADTH rather than depth: on a site whose plugins "
                   "store records in a non-public CPT, the same single request returns those records, "
                   "which is why the honest impact statement is 'any post-type content' and not "
                   "'unpublished posts'."},
    ],
    dynamic={"confirmed": True, "escalation_attempted": True,
             "attacker_role": "unauthenticated",
             "impact": "reads private/draft/pending/trashed posts and non-public CPT records, "
                       "full content, via one GET",
             "not_reached": "no write; single-post `p` targeting returned empty; post meta not rendered"},
    source="REST uielem/v1 /load_more (permission_callback=__return_true)",
    rule_id="sweep/unauth-query",
)

res = kb.promote(vf, {"round": "2026-08-05", "band": "5000-50000", "seed": 731020,
                      "engine": "engine8 sweep -> manual"})
print("promote ->", res)
