# cp-multi-view-calendar v1.4.39 — 2 CANDIDATES (IDOR x2), sqli=1 is FP
Router: cp-multi-view-calendar.php:24 add_action('init', data_management) -> ?cpmvc_do_action=mvparse&f=datafeed
 dispatches php/datafeed.php (de-facto UNAUTH router, per-method auth). Nonce cp_multiviewmain localized on
 PUBLIC pages (cp-public-int.inc.php:14) -> harvestable; logged-out uid-0 shared.
## sqli=1 FP: datafeed.php:261 raw $sql concat BUT $cond uses intval($calid) + date("Y-m-d H:i:s",strtotime($x))
   normalization + list_order ternary -> no tainted bytes survive. checkIfOverlapping :134 dead (const false)+esc_sql.
## FINDING 1 (HIGH): Subscriber arbitrary event modify/delete IDOR (B-type, mVDP IN)
 Entry datafeed.php update:38 / remove:43 / adddetails:48. Guard = check_ajax_referer(cp_multiviewmain) +
 cpmvc_confirm_basic() :83-92 = current_user_can('read') ONLY -> ANY subscriber. calendarId/id=intval ->
 updateCalendar :386 (UPDATE where id=%d) / removeCalendar :499 (delete where id=%d :549) / updateDetailedCalendar :411.
 NO ownership/membership/cap check on $id. Subscriber iterates id -> modify/delete ALL events site-wide.
 Exploit: load public [CPMV_CALENDAR] page (grab cpmvc_ajax_object.nonce) -> POST ?cpmvc_do_action=mvparse&f=datafeed&method=remove
  security=<nonce>&calendarId=<id>&rruleType=del_all -> event deleted. Loop = mass destruction/defacement. Confidence HIGH.
## FINDING 2 (HIGH unauth): unauthenticated event-data disclosure/IDOR (B-type, mVDP IN)
 Entry datafeed.php list:25 — NO check_ajax_referer, NO cap (contrast others). Unauth via init router.
 calid=intval($_GET['calid']) -> listCalendarByPage :211 / listCalendarByRange :315. Query filters calid only,
 NO published filter. Returns per-event title/starttime/endtime/description/location/owner(userID)/published (:288-303).
 Exploit unauth: POST ?cpmvc_do_action=mvparse&f=datafeed&method=list  viewtype=list&calid=1&list_order=asc&list_start=&list_end=&lastdate=
  -> dump all events for calid; increment calid to enumerate every calendar (incl unpublished). Confidence HIGH unauth, MED sensitivity.
## Note (A-type, by-design): 'add' :20 public-editing when view edition=='true' (documented feature).
STATUS: hold for dynamic confirm — F2 (unauth) cleanest, F1 (subscriber) higher impact.
