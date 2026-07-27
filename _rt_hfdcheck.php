<?php
$o = wc_get_order(189);
echo "sync_flag=".var_export($o->get_meta("hfd_sync_flag"),true)."\n";
echo "ship_number=".var_export($o->get_meta("hfd_ship_number"),true)."\n";
echo "rand_number=".var_export($o->get_meta("hfd_rand_number"),true)."\n";
foreach (wc_get_order_notes(array("order_id"=>189)) as $n) { echo "NOTE: ".$n->content."\n"; }
