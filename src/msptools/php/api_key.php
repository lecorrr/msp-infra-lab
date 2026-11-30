<?php

/*
 * Creates an API key for an existing user exactly as the web UI's auth/user/add_api_key does,
 * so the secret is stored hashed in config.xml.
 *
 * Usage: php -- <username> < api_key.php
 * Prints {"key": ..., "secret": ...} as the last line.
 */

require_once('legacy_bindings.inc');

use OPNsense\Auth\User;
use OPNsense\Core\Config;

$username = $argv[1] ?? '';
Config::getInstance()->lock();
$users = new User();
$user = $users->getUserByName($username);
if ($user === null) {
    Config::getInstance()->unlock();
    fwrite(STDERR, "no such user: {$username}\n");
    exit(1);
}
$key = $user->apikeys->add();
$users->serializeToConfig(false, true);
Config::getInstance()->save();

echo json_encode(['key' => $key['key'], 'secret' => $key['secret']]), PHP_EOL;
