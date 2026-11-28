# Category-based web filtering

Two controls that are often called "URL filtering" do different things:

- **Whole domains:** OPNsense's [Unbound blocklist policies](https://docs.opnsense.org/manual/unbound.html#blocklists) can use curated feeds or custom domain lists, scoped by source network, with exceptions. Start with separate category lists from a maintainer such as [HaGeZi](https://github.com/hagezi/dns-blocklists) or locally managed lists. A resolver can't tell one URL path from another. Report a policy block separately from an ordinary NXDOMAIN; a negative DNS answer by itself is not proof of enforcement.
- **URLs and paths:** [Squid ACLs](https://www.squid-cache.org/Doc/config/acl/) can enforce host/category and path rules when the client actually uses the proxy. An explicit proxy can deny a CONNECT target by hostname without decrypting HTTPS, but a path or a reliable in-page HTTPS block notice requires a supported, trusted inspection flow. Keep inspection limited to managed test clients; distinguish encrypted/pinned apps and unmanaged clients. Squid needs a classification feed or locally curated rules; it is not itself a dynamic web-category database.

A paid commercial option is [Zenarmor custom Web Controls](https://www.zenarmor.com/docs/opnsense/policies/web-control-rules). Its [plan documentation](https://www.zenarmor.com/docs/policies/configure-policy#web-control-rules) distinguishes the free preset profiles from paid custom categories. The appliance does not require this add-on.

## Starter catalog in OPNsense

Open **Services → Unbound DNS → Blocklists** and look for the **Starter:** rows. The set includes HaGeZi Threat Intelligence Mini, Gambling Mini, Social Networks and Pop-Up Ads, plus OISD NSFW for adult content. They use provider IDs already supported by OPNsense rather than bundled list files. New rows are disabled and scoped to one test client's IPv4 address; staging them neither downloads feeds nor reloads Unbound.

To provision the starter rows on a new appliance, copy the reviewed XML-model helper from opnsense/provision-dnsbl-catalog.php to the OPNsense console over a trusted management channel. Run php provision-dnsbl-catalog.php --check TEST_CLIENT_IPV4/32 and review the output. Run the same command with --stage-disabled to save. Existing rows with those descriptions are left intact. Test on a single endpoint before broadening any policy. To activate one category, verify its source and exceptions, enable that row only, save, and apply in the GUI. The chosen feed is fetched when applied; the offline installer does not redistribute it. Have a rollback path and verify allow and deny from the scoped client.

## Reproduce the category policy test

On Linux with Bash, Squid 6, iproute2, util-linux, Python 3 and curl:

```sh
bash scripts/test-web-categories.sh
```

The test starts a disposable loopback-only network namespace and uses synthetic `.test` sites. If unprivileged user namespaces are disabled, a local administrator can create the isolated namespace, bring up its loopback, and drop privileges to the invoking test account before running the script:

```sh
sudo unshare --net -- bash -c 'ip link set lo up && exec runuser -u "$1" -- bash "$2" --inside' _ "$(id -un)" "$(realpath scripts/test-web-categories.sh)"
```

Expected evidence: allowed control site HTTP 200; social, gaming and threat hosts HTTP 403; a precisely scoped social exception HTTP 200. Each result is checked against its access-log category. This tests enforcement and logging of explicit category ACLs, not real-world domain classification, HTTPS decryption, or default appliance policy. See [the separate lab HTTPS path test](https-policy.md). No live service is modified and no external site is contacted.

### Lab acceptance before rollout

Scope policy to the test desktop first, keep a separate management path, and test an allowed site, a denied category, a narrow exception, and a harmless unknown domain. Compare the desktop result with logs that record the decision and its actual policy/category; don't infer category hits from Zeek or Suricata alone. Validate DNS/proxy enforcement against the managed client's permitted egress paths before claiming coverage, and test rollback. For public packaging, review feed terms, freshness, false positives and resource size before including or redistributing any list.
