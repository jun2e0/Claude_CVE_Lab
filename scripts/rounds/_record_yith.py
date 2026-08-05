#!/usr/bin/env python
"""Record the CONFIRMED YITH plugin-fw metabox BAC.

This supersedes the ruling I made a few hours earlier, which closed the same
candidate as unreachable. That ruling rested on a bad probe: it inspected
$wp_filter on `wp_loaded`, which fires BEFORE `admin_init`, and logged to an
untagged append-only file, so I attributed an "admin_init FIRED" line to the wrong
request and concluded admin_init does not run on admin-ajax.php. It does.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import kb  # noqa: E402
from rt.verifier import VerifiedFinding  # noqa: E402

vf = VerifiedFinding(
    plugin="yith-woocommerce-popup",
    version="1.57.0",
    file="plugin-fw/includes/class-yit-metabox.php",
    line=492,
    vuln_class="broken_access_control",
    sink="authed-ajax:yith_plugin_fw_save_toggle_element_metabox",
    code="wp_ajax_yith_plugin_fw_save_toggle_element_metabox -> YIT_Metabox::save_toggle_element() -> delete_post_meta($post_id, $field_id)",
    engines=["engine1-manual", "engine4-authz"],
    agreement=True,
    guards=["nonce:metaboxes-fields-nonce"],
    verdict="likely_true_positive",
    confidence="high",
    severity_hint="high",
    source="$_REQUEST['post_ID'], $_REQUEST['toggle_id']",
    rationale=(
        "YIT_Metabox::save_toggle_element() checks wp_verify_nonce($_REQUEST['yit_metaboxes_nonce'], "
        "'metaboxes-fields-nonce') and absint($_REQUEST['post_ID']) and nothing else. Its elseif branch "
        "runs delete_post_meta($post_id, $field_id) with BOTH the target post and the meta key taken "
        "from the request, and there is no current_user_can('edit_post', $post_id) anywhere on the path. "
        "The nonce is printed by plugin-fw/templates/metaboxes/tab.php inside the post-edit metabox, so "
        "any user who can open ONE screen that renders a YITH metabox can mint it - and the CPT that "
        "renders it here is registered with capability_type 'post', which means Contributor. "
        "The handler is registered in YIT_Metabox::init(), which yith-woocommerce-popup calls from "
        "add_metabox() hooked to admin_init; admin_init DOES fire on admin-ajax.php (measured), so the "
        "action is present on the endpoint. This is framework code (plugin-fw) shipped inside every "
        "YITH plugin, so any YITH plugin that instantiates a metabox is affected."
    ),
    diff=(
        "--- a/plugin-fw/includes/class-yit-metabox.php\n"
        "+++ b/plugin-fw/includes/class-yit-metabox.php\n"
        "@@\n"
        "             $post_id = isset( $_REQUEST['post_ID'] ) ? absint( $_REQUEST['post_ID'] ) : false;\n"
        "             if ( ! $post_id ) {\n"
        "                 return;\n"
        "             }\n"
        "+            // The nonce only proves the request came from a page we rendered; it says\n"
        "+            // nothing about whether this user may edit THIS post.\n"
        "+            if ( ! current_user_can( 'edit_post', $post_id ) ) {\n"
        "+                return;\n"
        "+            }\n"
        "+            // And the toggle must belong to this metabox, not be any meta key at all.\n"
    ),
    verification=[{
        "method": "engine1_manual_review",
        "result": "hit",
        "detail": "nonce-only authed ajax -> delete_post_meta with request-controlled post id AND key",
    }],
)

status = kb.record(vf, context={
    "wordpress": "7.0.1",
    "php": "8.3.32",
    "docker_image": "wordpress:latest",
    "os": "Windows 11",
})
entry_id = vf.fingerprint()
print("recorded:", status, entry_id)

dyn = {
    "verdict": "confirmed",
    "method": "engine3-dynamic+chain+escalation",
    "evidence": (
        "Lab: WP 7.0.1, WooCommerce, yith-woocommerce-popup 1.57.0. Actor: a CONTRIBUTOR "
        "(user_can(edit_post, victim)=false, manage_options=false). "
        "(1) The contributor opens /wp-admin/post-new.php?post_type=yith_popup - a screen their role is "
        "allowed to open - and scrapes yit_metaboxes_nonce from the YITH metabox (HTTP 200, nonce "
        "3198904fea). (2) POST admin-ajax.php action=yith_plugin_fw_save_toggle_element_metabox with "
        "post_ID=<admin-owned post> and toggle_id=<any meta key>. Persisted state after: "
        "_rt_victim_meta DELETED and _thumbnail_id DELETED on post 335, whose post_author is 1 (admin). "
        "(3) Control: the same request with a bogus nonce leaves the meta intact, so the nonce is the "
        "only gate and it is obtainable at Contributor level. "
        "Registration was verified on the endpoint that executes it: an mu-plugin reading $wp_filter at "
        "SHUTDOWN (not wp_loaded, which fires before admin_init) reports "
        "wp_ajax_yith_plugin_fw_save_toggle_element_metabox registered=YES on admin-ajax.php."
    ),
    "escalation_attempted": (
        "S I-1/I-2 pass, measured on planted objects. (a) Traced the primitive to what a real site keeps "
        "in post meta rather than stopping at 'a meta row disappears'. WooCommerce product 337 "
        "(admin-owned): deleted _price, _regular_price and _stock_status -> wc_get_product()->get_price() "
        "is now '' and is_purchasable() is FALSE. A Contributor can therefore make every product in the "
        "shop unbuyable, which is what takes this past 'annoying' - hence A:L, named on that measurement. "
        "(b) Restriction-shaped meta: deleted a _rt_required_role key off an admin-owned page to show the "
        "primitive reaches the keys membership/restriction plugins use. NOT claiming an access-control "
        "bypass from that - whether a given plugin fails open or closed is its own question and I did not "
        "test a real one. (c) Did NOT rise: post_password is a COLUMN in wp_posts, not post meta, so the "
        "primitive cannot strip password protection - measured, the value survived the request. "
        "(d) Did NOT rise: this is delete-only for arbitrary keys; the sibling branch that WRITES goes "
        "through sanitize_and_save_field() and is restricted to fields registered in the metabox, so it "
        "is not an arbitrary-meta-write. (e) Not unauthenticated: the nonce is bound to a logged-in user, "
        "so Contributor is the floor, not anonymous."
    ),
}
print("dynamic:", kb.apply_dynamic(entry_id, dyn))

import json  # noqa: E402
p = kb.FINDINGS_DIR / f"{entry_id}.json"
rec = json.loads(p.read_text(encoding="utf-8"))
rec["cvss"] = (
    "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:L = 7.1 (claimed; A:L is named on the measured "
    "WooCommerce is_purchasable()=false) | 6.5 if a reviewer drops A:L"
)
rec["reachability"] = (
    "Needs a YITH plugin that instantiates a YIT_Metabox. yith-woocommerce-popup 1.57.0 does "
    "(add_metabox() on admin_init), on a CPT registered with capability_type 'post' -> Contributor can "
    "open the screen that mints the nonce. yith-woocommerce-gift-cards also instantiates one but guards "
    "it with `is_admin() && ! DOING_AJAX`, so it alone does not expose the endpoint. The other 19 YITH "
    "plugins in the KB instantiate no metabox."
)
p.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
print("cvss + reachability written")
