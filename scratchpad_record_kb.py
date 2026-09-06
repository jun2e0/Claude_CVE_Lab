import sys, datetime
sys.path.insert(0, "scripts")
from rt.verifier import VerifiedFinding
from rt import kb

diff = """--- a/admin/history_rvy.php
+++ b/admin/history_rvy.php
@@ else-branch of actAjaxRevisionDiffs (introduced 3.9.0) @@
         } else {
             $revisions = wp_get_post_revisions( $post->ID, array( 'check_enabled' => false ) );
             if ( ! $revisions ) { wp_send_json_error(); }
             $return = array();
             foreach ( wp_unslash($_REQUEST['compare']) as $compare_key ) {
                 list( $from, $to ) = explode( ':', $compare_key );
+                // FIX: authorize each compared id before rendering its content:
+                foreach ( array($from, $to) as $cid ) {
+                    if ( $cid && ! current_user_can('read_post', (int)$cid) && ! current_user_can('edit_post', (int)$cid) ) {
+                        continue 2;
+                    }
+                }
                 $return[] = array('id'=>$compare_key, 'fields'=>$this->getRevisionUIDiff($post,$from,$to));
             }
         }
"""

vf = VerifiedFinding(
    plugin="revisionary", version="4.0.2",
    file="admin/history_rvy.php", line=506,
    vuln_class="idor",
    sink="get-revision-diffs else-branch getRevisionUIDiff (no read_post on compare[] ids)",
    code="foreach ( wp_unslash($_REQUEST['compare']) as $compare_key ) { list($from,$to)=explode(':',$compare_key); $return[]=array('fields'=>$this->getRevisionUIDiff($post,$from,$to)); }",
    engines=["engine1-manual","engine3-dynamic"],
    agreement=True,
    guards=[],
    verdict="confirmed",
    confidence="high",
    rationale=("Authenticated (Subscriber+) IDOR / sensitive information disclosure. "
        "actAjaxRevisionDiffs() (registered admin/history_rvy.php:26 on wp_ajax_get-revision-diffs pri 1, "
        "overriding core's capability-checked handler) checks current_user_can('read_post',$post->ID) only on "
        "attacker-chosen $_REQUEST[post_id]. The else-branch (:506, introduced by the 3.9.0 refactor; 3.8.0 hard-returned) "
        "iterates $_REQUEST['compare'][] 'from:to' and calls getRevisionUIDiff($post,$from,$to) which get_post()s the "
        "attacker-supplied ids and renders post_title/content/excerpt via wp_text_diff with NO read_post/edit_post check. "
        "No nonce -> also CSRF-able. Distinct from the <=3.5.15 CVE (workflow branch, fixed 3.5.16 and still fixed): "
        "this is a 3.9.0 regression via a different path, present through latest 4.0.2. "
        "Not in Patchstack/WPScan/Wordfence/NVD for 3.9.0+ (dup-checked 2026-09-06)."),
    severity_hint="medium",
    diff=diff,
    source="$_REQUEST['compare'][] (post ids)",
)
dyn = {
    "verdict": "confirmed", "engine": "engine3-dynamic",
    "evidence": ("Subscriber 'lowpriv' (user71, no rights on private post 268) POSTed "
        "action=get-revision-diffs&post_id=269&revision=269&compare[]=0:268 to admin-ajax.php: "
        "HTTP 200 success:true, JSON leaked private post 268 title 'SECRET_TITLE_RVY' and content "
        "'TOPSECRET_MARKER_9f3a2b'. Logged-out=400/'0'; subscriber normal read of p=268=HTTP404 hidden. "
        "Leak limited to post_title/content/excerpt. CVSS 6.5 AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N."),
    "at": datetime.datetime.utcnow().isoformat()+"Z",
}
action = kb.record(vf, context={"affected_range":"3.9.0 - 4.0.2","cwe":"CWE-639"})
print("record:", action)
# fold dynamic confirmation into the record by fingerprint id
fid = vf.fingerprint()
print("fingerprint:", fid)
res = kb.apply_dynamic(fid, dyn, payload="action=get-revision-diffs&post_id=269&revision=269&compare[]=0:268")
print("apply_dynamic:", res)
