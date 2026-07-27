<?php
foreach ([183=>"pending",184=>"on-hold",185=>"completed",186=>"cancelled",187=>"refunded"] as $id=>$before) {
  $o = wc_get_order($id);
  echo str_pad($before,10)." #".$id." -> status=".str_pad($o->get_status(),12)." pm=".str_pad($o->get_payment_method(),8)." paid=".($o->is_paid()?"yes":"no")."\n";
}
