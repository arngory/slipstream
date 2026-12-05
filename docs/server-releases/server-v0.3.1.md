slipstream-server on picoquic `b767878` of arngory/picoquic, branch `slipstream`: upstream tag `v2026.12.04.27cd40d` merged into the slipstream line (88 upstream commits; arngory/picoquic#2). No change on the wire; nothing else in the server changed.

- From upstream picoquic: spurious rebinding and reset handling, checks of connection IDs in path tuples, the repeat of ACK Frequency and BDP frames, BBR's send limited by the window. The server sets no congestion window of its own (its sends answer the client's DNS polls), so those of the controllers do not change what it sends.
- The enforced initial MTU stays 64, the receive window 256 KiB, the Version Negotiation fix and the rest of the slipstream series as in server-v0.3.0: the series' changes are the same lines on the new base (picoquic's FORK.md).
- Clients on either picoquic line work with it: the client of before (`6619b3b`, picoquic `3743026`) and the client on `b767878` (`5740b6e`) both carry a tunnel through this server on a 134-character zone with dnsauth-v2, and through server-v0.3.0 (checked on local builds, 2026-12-05; raycontrol's TestSlipstreamWithNikoServer).
- picoquic's own tests under ASan and UBSan: no report in 825 tests. The Server workflow builds the static servers (amd64, arm64) and runs test/server/run.sh on them.

---

slipstream-server на picoquic `b767878` из arngory/picoquic, ветка `slipstream`: в линию slipstream влит upstream-тег `v2026.12.04.27cd40d` (88 коммитов upstream; arngory/picoquic#2). На проводе ничего не меняется; в самом сервере больше ничего не менялось.

- Из upstream picoquic: обработка ложных переездов и сбросов, проверки ID соединений в кортежах путей, повтор кадров ACK Frequency и BDP, отправка BBR при упоре в окно. Своего окна перегрузки сервер не держит (его отправка отвечает на DNS-опросы клиента), так что правки контроллеров его отправку не меняют.
- Enforced initial MTU по-прежнему 64, окно приёма 256 КиБ, исправление Version Negotiation и остальная серия slipstream — как в server-v0.3.0: правки серии — те же строки на новой базе (FORK.md picoquic).
- С ним работают клиенты обеих линий picoquic: прежний клиент (`6619b3b`, picoquic `3743026`) и клиент на `b767878` (`5740b6e`) проводят туннель через этот сервер на зоне в 134 символа с dnsauth-v2, и через server-v0.3.0 (проверено на локальных сборках, 2026-12-05; TestSlipstreamWithNikoServer в raycontrol).
- Собственные тесты picoquic под ASan и UBSan: ни одного замечания на 825 тестах. Workflow Server собирает статические серверы (amd64, arm64) и гоняет на них test/server/run.sh.
