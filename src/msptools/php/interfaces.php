<?php

/*
 * Desired state for interface assignment and addressing. OPNsense 26.7 has no API for interface
 * addresses, so this edits config.xml and applies it with the functions the console menu uses
 * (scripts/shell/setaddr.php).
 *
 * Usage: php -- <base64 JSON> [dry-run] < interfaces.php
 * The JSON is a list of {"identifier": "wan"} or {"device": "vtnet2"} objects with "settings",
 * the config.xml fields of that interface; true is stored as "1", false removes the field.
 * Prints {"devices": {device: identifier}, "changes": [...]} as the last line.
 */

require_once('config.inc');
require_once('interfaces.inc');
require_once('util.inc');
require_once('filter.inc');
require_once('system.inc');

function abort(string $message)
{
    fwrite(STDERR, $message . "\n");
    exit(2);
}

$wanted = json_decode(base64_decode($argv[1] ?? '', true) ?: 'null', true);
if (!is_array($wanted)) {
    abort('expected a base64 JSON list of interfaces as the first argument');
}
$dry_run = ($argv[2] ?? '') === 'dry-run';

$devices = [];
foreach ($config['interfaces'] as $ident => $node) {
    if (!empty($node['if'])) {
        $devices[$node['if']] = $ident;
    }
}

$changes = [];
foreach ($wanted as $item) {
    if (isset($item['identifier'])) {
        $ident = $item['identifier'];
        if (!isset($config['interfaces'][$ident])) {
            abort("interface {$ident} is not assigned");
        }
        $action = 'update';
    } elseif (isset($devices[$item['device']])) {
        $ident = $devices[$item['device']];
        $action = 'update';
    } else {
        /* the next free optN, the identifier the assignment page would pick */
        $n = 1;
        while (isset($config['interfaces']["opt{$n}"])) {
            $n++;
        }
        $ident = "opt{$n}";
        $config['interfaces'][$ident] = ['if' => $item['device']];
        $devices[$item['device']] = $ident;
        $action = 'assign';
    }

    $fields = [];
    foreach ($item['settings'] as $key => $value) {
        $have = $config['interfaces'][$ident][$key] ?? null;
        if ($value === false) {
            if ($have !== null) {
                unset($config['interfaces'][$ident][$key]);
                $fields[] = $key;
            }
            continue;
        }
        $want = $value === true ? '1' : (string)$value;
        if ($have === null || (string)$have !== $want) {
            $config['interfaces'][$ident][$key] = $want;
            $fields[] = $key;
        }
    }
    if ($action === 'assign' || $fields) {
        $changes[] = [
            'interface' => $ident,
            'device' => $config['interfaces'][$ident]['if'],
            'action' => $action,
            'fields' => $fields,
        ];
    }
}

if ($changes && !$dry_run) {
    write_config('msp: interface assignment and addressing');
    foreach ($changes as $change) {
        interface_reset($change['interface']);
        interface_configure(false, $change['interface'], true);
    }
    filter_configure_sync();
}

echo json_encode(['devices' => $devices, 'changes' => $changes]), PHP_EOL;
