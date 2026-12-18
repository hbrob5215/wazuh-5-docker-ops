# wazuh-5-docker-ops

An [Agent Skill](https://docs.claude.com/en/docs/agents-and-tools/agent-skills/overview) for Claude: operating, migrating and extending a **single-node Wazuh 5.0** deployment on **Docker**, including **Synology DSM**.

🇵🇱 [Polska wersja poniżej](#polski)

## What it covers

- Content Manager in Wazuh 5.0: custom integrations, decoders and Sigma rules (draft → test → custom), logtest, promotion
- Security Analytics detectors
- Alerting monitors, including doc-level monitors that trigger **active response** (e.g. an IP blocklist on a firewall)
- E-mail notifications and the indexer keystore
- ISM retention pitfall: Wazuh index templates override your own policies
- Docker and Synology DSM pitfalls (dashboard on port 443, missing seccomp, Compose project names, volumes)
- Agent image without python3, enrollment tokens, agent groups
- Migration from **5.0.0 release candidates to GA** (new deployment next to the old one, exporting content and history)

Not covered: multi-node clusters, Wazuh 4.x, Kubernetes.

## Install

- **Claude.ai / Claude Desktop:** download the `wazuh-5-docker-ops` folder as a ZIP and upload it in *Settings → Capabilities → Skills*.
- **Claude Code:** copy the `wazuh-5-docker-ops` folder to `~/.claude/skills/` (or `.claude/skills/` in your project).

Claude loads the skill automatically when your request is about Wazuh 5.0 on Docker.

## Notes

The skill was written from a real home-lab deployment (Wazuh 5.0.0 GA on a Synology NAS, December 2026). Versions and ids change: always check the live state of your own system before acting. Use at your own risk.

## License

[MIT](LICENSE)

---

<a id="polski"></a>
## Polski

Skill dla Claude do utrzymania, migracji i rozbudowy **jednowęzłowego Wazuh 5.0** w **Dockerze**, także na **Synology DSM**. Treść skilla jest po angielsku, ale Claude korzysta z niego tak samo dobrze w rozmowie po polsku.

### Zakres

- Content Manager w Wazuh 5.0: własne integracje, dekodery i reguły Sigma (draft → test → custom), logtest, promocja zmian
- Detektory Security Analytics
- Monitory Alerting, w tym monitory doc-level uruchamiające **odpowiedź aktywną** (np. blokowanie adresów IP na zaporze)
- Powiadomienia e-mail i keystore indeksera
- Pułapka retencji ISM: szablony indeksów Wazuh nadpisują własne polityki
- Pułapki Dockera i Synology DSM (dashboard na porcie 443, brak seccomp, nazwy projektów Compose, woluminy)
- Obraz agenta bez python3, tokeny rejestracji, grupy agentów
- Migracja z wersji **5.0.0 RC do GA** (nowe wdrożenie obok starego, eksport treści i historii)

Poza zakresem: klastry wielowęzłowe, Wazuh 4.x, Kubernetes.

### Instalacja

- **Claude.ai / Claude Desktop:** pobierz folder `wazuh-5-docker-ops` jako ZIP i wgraj go w ustawieniach Claude (*Settings → Capabilities → Skills*).
- **Claude Code:** skopiuj folder `wazuh-5-docker-ops` do `~/.claude/skills/` (albo do `.claude/skills/` w projekcie).

Claude sam wczyta skill, gdy prośba dotyczy Wazuh 5.0 w Dockerze.

### Uwagi

Skill powstał na podstawie rzeczywistego wdrożenia w domowym labie (Wazuh 5.0.0 GA na NAS-ie Synology, grudzień 2026). Wersje i identyfikatory się zmieniają, więc przed działaniem zawsze sprawdź bieżący stan własnego systemu. Używasz na własną odpowiedzialność.

### Licencja

[MIT](LICENSE)
