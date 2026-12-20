---
name: wazuh-5-docker-ops
description: Operates, migrates and extends a single-node Wazuh 5.0 deployment on Docker, including Synology DSM. Use when writing Content Manager decoders or rules, building detectors and Alerting monitors with active response, fixing ISM retention, or upgrading from a 5.0 release candidate to GA.
---

# Wazuh 5.0 on Docker – operations, pitfalls and API recipes

Practical knowledge from running a single-node Wazuh 5.0 (wazuh-docker, OpenSearch 3.x based indexer) on a home/SMB NAS, including the move from 5.0.0-rc1 to 5.0.0 GA. Use it when you deploy, migrate, troubleshoot or extend Wazuh 5.0 in Docker: custom decoders and Sigma rules in the Content Manager, Security Analytics detectors, Alerting monitors that trigger active response (e.g. an IP blocklist on a firewall), e-mail notifications, ISM retention, agent images.

Wazuh 5.0 changed a lot compared with 4.x. Do not apply 4.x habits (ossec.conf rules/decoders, `<active-response>` in the manager, `wazuh-alerts-*`) without checking.

## Working rules

1. Read before you write. Check the live state (versions, ids, counts, index names) before every conclusion; ids and versions in notes are snapshots.
2. A failed query means "unknown", not "no problem". An empty result of a successful query is an observation.
3. Never put secrets in chat, URLs or the browser. Passwords, API keys and SMTP credentials are typed by the operator in a terminal or go into the indexer keystore.
4. One change, one check. Back up a config file before replacing it, ask for its current content from the host first (several sessions may have edited it), keep a written rollback for every change.
5. Restarting the agent clears active-response timers (see "Active response"). Restarting the indexer interrupts indexing. Ask before either.
6. An action that sends something (test e-mail, block) may have run even if the browser returned nothing – check its effect before repeating it.

## Architecture that works (single node)

devices → syslog relay (rsyslog container, noise filters, daily files) → file `network-YYYY-MM-DD.log` → Wazuh agent container (reads the files) → manager (engine decoders from the Content Manager) → indexer data streams `wazuh-events-v5-<category>` → Security Analytics detectors (Sigma rules) → `wazuh-findings-v5-*` → Alerting doc-level monitor → notification channel of type active response → agent `wazuh-execd` → your script (e.g. adds the source IP to a firewall address group).

- In 5.0 the indexer (Alerting) decides about the response; the manager only forwards the command to the agent.
- Expose only what is needed: agent port 1517 (5.x agents) on the LAN interface, Server API 55000 on 127.0.0.1, dashboard on 127.0.0.1 behind a reverse proxy, syslog relay only in LAN/VPN. Defaults of the official compose publish 1514/1515/1517/55000 on all interfaces – change them.

## Browser console recipes (dashboard session, header `osd-xsrf: true`)

- OpenSearch via the dashboard proxy: `POST /api/console/proxy?path=<path without leading slash>&method=<GET|POST|PUT|DELETE>` with a JSON body. GET also goes as POST with `method=GET`. Keep long scripts under ~45 s per call; store objects between calls in `window`.
- `Unauthorized` = the dashboard session expired (GA default TTL is 15 min, `opensearch_security.session.ttl`). Log in again and retry.
- Security Analytics / Content Manager: call the dashboard routes directly on the origin, WITHOUT `/api` and WITHOUT the console proxy: `fetch('/_plugins/_security_analytics/...')`. Responses are wrapped: `{ok:true, response:{...}}` – search hits are in `response.hits.hits`, a single item in `response.item`. Reading `hits.hits` directly gives an empty list and a false "no rules" conclusion.
- Wazuh Server API from the dashboard: `POST /api/request` with `{method, path, body, id:'default'}`.
- Saved objects: `/api/saved_objects/_export` and `_import?overwrite=true`; the import keeps ids.

## Content Manager (custom decoders and rules)

Spaces: `draft` → `test` → `custom` (Standard = Wazuh content). You edit in draft and promote.

- Integration: `POST /_plugins/_security_analytics/integrations` `{document:{mode:'user-managed',category,enabled:true,tags:null,metadata:{title,description,documentation,author,references:[],supports:[]}},space:{name:'draft'}}`.
- Decoder: `POST /decoders` `{documentJson: JSON.stringify(doc), integrationId}`; update `PUT /decoders/<id>` `{documentJson}` (doc without `id`). Doc shape: `name`, `enabled`, `metadata`, `parents:['decoder/<parent>/0']`, `check:[{'event.original':"contains('...')"}]`, `normalize:[{map:[{field:'expression'}]}, {check:[...], map:[...]}]`.
- Rule: `POST /rules` `{document:{id:'',category,status,tags:[{value}],log_source:{product},detection:'<Sigma YAML as text>',level,false_positives:[{value}],metadata:{title,author,description,references,documentation:'',supports:[]},mitre:'',compliance:'',enabled:true},integrationId}`. Update `PUT /rules/<id>` WITHOUT `integrationId` (400 otherwise) and with `log_source`, not `logsource`.
- Policy: `PUT /policies/draft` `{root_decoder,integrations,filters,enrichments,enabled,index_unclassified_events,index_discarded_events,metadata}`. `root_decoder` is a decoder id. `GET /policies/<space>` may say "Policy not found" – read the index `wazuh-threatintel-policies-a` instead. With unclassified events not indexed, lines without a matching decoder are silently dropped.
- Promote: `GET /integrations/promote/draft` (review the change list), `POST /integrations/promote` `{space:'draft', changes}`; then the same from `test`. The engine picks changes up after ~1 min; already indexed events are not reprocessed.
- Logtest (test space only): `POST /logtest` `{document:{queue:1,location:'/var/log/remote/x.log',event,trace_level:'NONE',metadata:{},space:'test'}}`; add `integration:<integration id>` to get `detection.matches`.
- Version check across spaces: indexes `wazuh-threatintel-decoders-a` / `-rules-a`, `match_phrase` on `document.name`, compare `space.name` and `hash.sha256`.
- Expression helpers: `regex_extract($event.original, 'pattern (group)')`, `contains()`, `regex_match()`. In GA the helper `downcase` is called `lowercase` (rc1 content fails with "Operation builder 'downcase' not found"). Avoid backslashes in regexes: use `[.]`, `[[]`, `[]]`, `[(]`. Synology DSM writes TAB as `#011` in syslog.
- `event.original` is not searchable – search `message`, `event.dataset`, `event.action`. In findings the rule title is `wazuh.rule.title`.

## Detectors

- `POST /_plugins/_security_analytics/detectors` `{type:'detector',detector_type:<log type>,name,enabled:true,schedule:{period:{interval:1,unit:'MINUTES'}},inputs:[{detector_input:{indices:[...],custom_rules:[{id:<rule document id>}],pre_packaged_rules:[]}}],triggers:[]}`.
- A new rule works only after it is added to a detector (`PUT /detectors/<id>` with the full object, `threat_intel_enabled:false`).
- Standard detectors shipped with Wazuh may be enabled by default after a fresh install – review them (noise, load).
- After an indexer restart the cluster may stay red for a long time because of the detectors' query indices; `POST .opensearch-sap-*detectors-queries*/_flush` is safe and usually brings green within seconds.

## Alerting monitors and active response

- Only a doc-level monitor on `wazuh-findings-*` can trigger active response; a bucket-level monitor cannot block. Move thresholds into the rule/script, not into the monitor.
- The AR action id MUST start with `activeResponse` and the message must be `{{ctx.alerts.0.related_doc_ids}}`. The channel is an active-response config with the target agent id – after re-enrolling, the agent id usually changes (e.g. 002 → 001) and the channel must be updated.
- Monitor limit: `plugins.alerting.monitor.max_monitors` (default 10). 400 "more than the allowed monitors" → raise it (cluster setting).
- `action_execution_scope.per_execution` does not persist – use `per_alert` with `actionable_alerts:["NEW"]` and throttle; re-read with GET after saving.
- Bucket-level templates only see `bucket_keys`. Test with `_plugins/_alerting/monitors/_execute?dryrun=true` before saving.
- Search monitors: `POST _plugins/_alerting/monitors/_search` `{size:100,query:{match_all:{}}}` and filter `_source.type==='monitor'`.

## Notifications (e-mail)

- SMTP account and e-mail channel: `_plugins/_notifications/configs` (you can set your own `config_id`). Test: `GET _plugins/_notifications/feature/test/<channel id>`.
- Credentials live in the indexer keystore (`opensearch-keystore add opensearch.notifications.core.email.<account>.username/.password`), typed by the operator. Run keystore commands with `-e OPENSEARCH_PATH_CONF=/usr/share/wazuh-indexer/config`; a keystore written by root breaks `POST _nodes/reload_secure_settings` (access_denied) – fix owner to the indexer user and mode 660.
- Mounting the keystore read-only (`:ro`) protects it from rebuilds. In GA the startup script creates a keystore only if the file does not exist, so a mounted existing keystore is used as is.

## ISM retention pitfall

The Wazuh index templates (`wazuh-events-v5-*-template`, `wazuh-findings-v5-*-template`) set `index.plugins.index_state_management.policy_id` explicitly (GA: `stream-events-policy`, `stream-findings-policy` – delete 1 h after a rollover at 200 M docs). This wins over `ism_template` of your own policies.
- Fix: set your policy id in the 16 templates (GET each, change only that setting, PUT back, keep a copy) and on the current backing indices use `_plugins/_ism/remove/<pattern>` + `_plugins/_ism/add/<pattern>` `{policy_id}`. `change_policy` alone waits for the current action to finish, and the hot-state rollover action never finishes.
- Verify with `_plugins/_ism/explain/.ds-wazuh-*` after every rollover, indexer restart and Wazuh upgrade.

## Docker and Synology DSM pitfalls

- **Dashboard cannot bind 443 on DSM.** GA runs the dashboard as non-root; Docker allows low ports through `net.ipv4.ip_unprivileged_port_start`, which kernels older than 4.11 (DSM 7 uses 4.4) do not have → `listen EACCES 0.0.0.0:443`. Set `SERVER_PORT=5601` in the dashboard environment (the image writes `server.port` at every start), map `127.0.0.1:5601:5601`, healthcheck on 5601.
- DSM kernel has no seccomp: set `bootstrap.system_call_filter=false` for the indexer.
- Two Compose projects with the same `container_name`s: never run both; switch with `docker compose -p <old> down` (no `-v`!) and `-p <new> up -d`. "Stop" in a GUI is not enough.
- Volume names get the project prefix (`<project>_wazuh_etc`). `docker run -v <wrong name>:...` silently creates an empty volume – list volumes first.
- A new project must have a new name, otherwise Compose attaches the old volumes.
- Prefer CLI over GUI "build/recompose" buttons; check `docker compose config --quiet` after every compose change.
- Files mounted one by one: replace with `cp new old` (same inode, no restart). Editors/file managers that create a new inode require a container restart.
- **The manager restarts itself under load.** The GA manager image's `/entrypoint.sh` runs `wazuh-manager-control status` every 15 s with a hard-coded 5 s limit (`STATUS_TIMEOUT=5`, still hard-coded on main). A slow answer (wazuh-db query timeouts, a large IOC list sync) counts as a hang: it logs "Wazuh Manager is not running as expected, exiting so the container can be restarted...", sends SIGTERM to the daemons and the restart policy brings the container back (Synology mails "unexpected stop"). Count it with `docker logs <manager> 2>&1 | grep -c 'not running as expected'`. Fix: `docker cp <manager>:/entrypoint.sh manager-entrypoint.sh.orig`, change only that line to `STATUS_TIMEOUT="${STATUS_TIMEOUT:-30}"`, mount the copy `:ro` over `/entrypoint.sh`, set `STATUS_TIMEOUT=30` in the manager environment, `docker compose config --quiet`, then `up -d --no-deps <manager service>`. Repeat the copy for every new manager image; never mount an old copy into a new image.
- **A longer manager outage loses events; it does not only delay them.** A 5.0 agent logs "Manager unreachable. Pausing module event production". After ~1 minute outages it caught up; after a 13-minute outage it did not resend lines read from a log file in that window. Keep manager restarts short, check the per-minute event histogram (`min_doc_count: 0`) afterwards and record any gap with its time window. The first start of a recreated manager container may fail once with `resolve-credentials: internal error: TimeoutExpired`; the restart policy retries.

## Agent image

- The official `wazuh/wazuh-agent:5.0.0` image (Amazon Linux 2023) has no python3. Active-response scripts with `#!/usr/bin/python3` fail with "exec ... no such file or directory". Build a derived image: `FROM wazuh/wazuh-agent:5.0.0` + `RUN dnf -y install python3 && dnf -y upgrade --releasever=latest && dnf clean all`.
- Amazon Linux 2023 pins the repo version from build day: without `--releasever=latest` dnf sees no updates. `dnf` in the GA image has no `--security` option.
- The Wazuh agent itself is not an rpm package; `dnf upgrade` does not change it. Apply OS fixes by rebuilding the image, not inside a running container.
- Enrollment in 5.x: one-time token from the Server API (`POST /agents/enrollment-tokens` with `max_uses:1`), passed to the agent as an environment variable. Keep it out of logs.
- Agent groups: create the group and upload `agent.conf` via `PUT /groups/<group>/configuration` with `Content-Type: application/xml` (octet-stream → 415). Group config is not migrated with a new deployment.
- Recidivism for timed blocks: `<repeated_offenders>` in the agent's `<active-response>` block (minutes, e.g. `43200,129600` for 30 and 90 days).

## Active response blocklist design (firewall address group)

- `wazuh-execd` keeps block timers only in memory. Restarting or recreating the agent leaves addresses in the firewall group without timers – they never expire. Solution: a daily "prune" job that computes expiry from history (`wazuh-active-responses*` → `event.doc_id`/`event.index` → finding → `source.ip`) and removes expired addresses in one write, with a backup file and a `--restore` option; keep manual entries (no history) unless told otherwise.
- After a new deployment that history starts from zero. Export it from the old indexer (see migration) and feed it to the prune job as an extra file.
- Guard the group size: when the group is full the script can only log a failure in the agent's `active-responses.log`, which does not reach the indexer – monitor the size separately.
- Never block allowlisted/own addresses; test from a mobile network and remove the test block afterwards.
- Give the prune job its own read-only indexer user (role: `cluster_composite_ops_ro`, `read` on `wazuh-active-responses*`, `.ds-wazuh-active-responses-*`, `wazuh-findings-v5-*`, `.ds-wazuh-findings-v5-*`).

## Migration 5.0.0-rcX → GA

- There is no supported in-place upgrade from rc1 (wazuh/wazuh#40338); tag swapping works only between later 5.x releases. Plan a new deployment next to the old one: new directory from the release tarball, new project name, new data dir, new certificates and passwords; keep the old one stopped (not deleted) as rollback until the observation period ends.
- Before the switch, export from the old dashboard/indexer: custom integrations/decoders/rules (Content Manager indices), detectors, monitors, notification configs, ISM policies, saved objects, your own indices, cluster settings. Without snapshots nothing else comes over.
- Recreate in the new one: POST does not keep ids (new ids for integrations, decoders, rules, detectors); notification configs and saved objects can keep their ids. Fix references (policy root decoder, detector rule ids, AR channel agent id).
- Check the GA images before the switch: package versions and a vulnerability scan (e.g. trivy, CRITICAL/HIGH with fix).
- Read old history without touching the old data: copy the old indexer data dir, run the old indexer image on the copy with `--network none` (no monitor can send mail or blocks), `--user <indexer uid>`, `-e OPENSEARCH_PATH_CONF=/usr/share/wazuh-indexer/config`, and a minimal `opensearch.yml` (original `cluster.name`, `discovery.type: single-node`, `plugins.security.disabled: true`, `path.data`, `network.host: 127.0.0.1`). Bypassing the entrypoint without `OPENSEARCH_PATH_CONF` fails on `/etc/sysconfig/wazuh-indexer`; the original yml fails on empty `plugins.security.authcz.admin_dn` filled by the entrypoint. Query it with `docker exec <c> curl http://127.0.0.1:9200/...`.
- Things that change for monitoring around Wazuh: dashboard page title (GA: "Wazuh dashboard"), agent ids, index template policies, session TTL.
- Do not drop a local patch of the old image (for example a mounted entrypoint) just because a new version is out: diff the same file in the new image first. The 5 s manager status limit above was still in GA.
- Cleanup of the old deployment only after inventory: scheduled jobs often still use scripts and credential files from the old directory, and the syslog directory may be shared.

## Examples

Console proxy query from the dashboard page (browser console):

```js
const q = async (path, method = 'GET', body) => {
  const r = await fetch('/api/console/proxy?path=' + encodeURIComponent(path) + '&method=' + method,
    { method: 'POST', headers: { 'osd-xsrf': 'true', 'content-type': 'application/json' },
      body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, json: await r.json() };
};
await q('_cluster/health');
```

Content Manager search (note the `response` wrapper):

```js
const r = await fetch('/_plugins/_security_analytics/rules/_search?prePackaged=false&space=draft',
  { method: 'POST', headers: { 'osd-xsrf': 'true', 'content-type': 'application/json' },
    body: JSON.stringify({ size: 100, query: { match_all: {} } }) });
const hits = (await r.json()).response.hits.hits;
```

Check which ISM policy the current data streams really use:

```js
await q('_plugins/_ism/explain/.ds-wazuh-*');
```

Dashboard on a kernel older than 4.11 (DSM), in `docker-compose.yml`:

```yaml
wazuh.dashboard:
  environment:
    - SERVER_PORT=5601
  ports:
    - "127.0.0.1:5601:5601"
```

## After every change – checklist

Cluster health green; events flowing per dataset (compare with the same time yesterday); latest finding timestamps; a test of the AR script (`--test`-style call); notification test; ISM explain; detectors enabled; agent connected and on the expected version; scheduled jobs' last result. Write down what changed, how it was verified, where the backup is and how to roll back.
