<?php
// Stage named, opt-in policies through the installed OPNsense Unbound model.
// Does not reconfigure/reload Unbound, fetch lists, or enable a policy.
declare(strict_types=1);

use OPNsense\Core\Config;
use OPNsense\Unbound\Unbound;

if (PHP_SAPI !== 'cli') {
    exit(2);
}
exec('/usr/bin/id -u', $identity, $status);
if ($status !== 0 || $identity !== ['0']) {
    fwrite(STDERR, "Run as root on the OPNsense console.\n");
    exit(2);
}
if ($argc !== 3 || !in_array($argv[1], ['--check', '--stage-disabled'], true)
    || !str_ends_with($argv[2], '/32')
    || filter_var(substr($argv[2], 0, -3), FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
    fwrite(STDERR, "Usage: php provision-dnsbl-catalog.php --check|--stage-disabled TEST_CLIENT_IPV4/32\n");
    exit(2);
}
$scope = $argv[2];
$base = '/usr/local/opnsense/mvc';
chdir($base);
require_once 'script/load_phalcon.php';

$catalog = [
    'hgz013' => 'Starter: Threat Intelligence (HaGeZi Mini)',
    'hgz021' => 'Starter: Gambling (HaGeZi Mini)',
    'hgz022' => 'Starter: Social Networks (HaGeZi)',
    'oisd2'  => 'Starter: Adult Content (OISD NSFW)',
    'hgz010' => 'Starter: Pop-Up Ads (HaGeZi)',
];
$schema = simplexml_load_file($base . '/app/models/OPNsense/Unbound/Unbound.xml', 'SimpleXMLElement', LIBXML_NONET);
if (!$schema) {
    throw new RuntimeException('Unable to read the installed Unbound schema.');
}
foreach ($catalog as $type => $name) {
    if (count($schema->xpath('/model/items/dnsbl/blocklist/type/OptionValues/*/' . $type) ?: []) !== 1) {
        throw new RuntimeException("Unsupported installed DNSBL provider: $type");
    }
}

$config = Config::getInstance()->lock();
try {
    $model = new Unbound();
    $rows = $model->dnsbl->blocklist;
    $known = [];
    foreach ($rows->iterateItems() as $row) {
        $known[(string)$row->description] = $row;
    }
    $added = 0;
    foreach ($catalog as $type => $name) {
        if (array_key_exists($name, $known)) {
            $row = $known[$name];
            printf("PRESENT [%s] %s (%s)\n", (string)$row->enabled === '1' ? 'enabled' : 'disabled', $name, (string)$row->source_nets);
            continue;
        }
        $row = $rows->add();
        $row->enabled = '0';
        $row->type = $type;
        $row->source_nets = $scope;
        $row->cache_ttl = '72000';
        $row->nxdomain = '1';
        $row->description = $name;
        if ((string)$row->enabled !== '0' || (string)$row->type !== $type || (string)$row->source_nets !== $scope) {
            throw new RuntimeException("Unexpected model normalization for $name");
        }
        printf("MISSING [will stage disabled] %s (%s)\n", $name, $scope);
        $added++;
    }
    if ($added > 0) {
        foreach ($model->performValidation() as $error) {
            throw new RuntimeException('Unbound model validation failed: ' . $error->getField());
        }
        if ($argv[1] === '--stage-disabled') {
            $model->serializeToConfig();
            $config->save('Stage disabled NGFW starter DNS category policies');
            printf("Saved %d disabled category policies. No service reload requested.\n", $added);
        } else {
            printf("Would stage %d disabled category policies. No changes saved.\n", $added);
        }
    } else {
        echo "No changes needed.\n";
    }
} finally {
    $config->unlock();
}
