<?php
$uid = 176;
printf("editor install_plugins=%s activate_plugins=%s edit_others_posts=%s manage_options=%s\n",
  user_can($uid, 'install_plugins') ? 'YES' : 'NO',
  user_can($uid, 'activate_plugins') ? 'YES' : 'NO',
  user_can($uid, 'edit_others_posts') ? 'YES' : 'NO',
  user_can($uid, 'manage_options') ? 'YES' : 'NO'
);
