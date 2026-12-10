# ADR 0011: The deny file is reloaded by nginx's side, not by abgard

Status: accepted, 2026-12-10 (P2)

## Decision
abgard only writes the `geo` include atomically. Reloading nginx is done next to nginx
(the example `start.sh` polls every 2 s, runs `nginx -t`, then reloads; on a host, a
systemd path unit). abgard runs no commands from config and needs no access to nginx.

## Consequences
The abgard image stays distroless with no shell and no extra privileges. Fallback
blocks take effect within the sync interval plus the poll interval (12 s by default;
4 s in the e2e config).
