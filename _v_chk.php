<?php
$id = (int) get_option("rt_btcpaygf_order_id");
$o = wc_get_order($id);
echo "order=".$id." status=".($o?$o->get_status():"-")." pm=".($o?$o->get_payment_method():"-")." paid=".($o&&$o->is_paid()?"yes":"no")."\n";
$o2 = wc_get_order(191);
echo "order191 status=".($o2?$o2->get_status():"(deleted)")." paid=".($o2&&$o2->is_paid()?"yes":"no")."\n";
