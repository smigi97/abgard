# nginx integration

Two ways to enforce at nginx, usable together. The full working config is
`deploy/compose/nginx/nginx.conf`, tested by `test/e2e/nginx_e2e_test.go`.

## 1. Live check with `auth_request`

Every request asks abgard first, on a keep-alive connection. The module is not built
by default (`--with-http_auth_request_module`); the official `nginx:1.29-alpine`
image includes it (checked with `nginx -V`, 2026-12-10).

```nginx
upstream abgard {
    server 172.30.0.20:8081 max_fails=1 fail_timeout=5s;  # an address, not a DNS name
    server 127.0.0.1:8091 backup;                         # local fail-open answer
    keepalive 16;
}

server {
    location / {
        auth_request     /_abgard;
        auth_request_set $ag_action $upstream_http_x_abgard_action;
        error_page 403 = @abgard_denied;
        proxy_pass http://app;
    }

    location = /_abgard {
        internal;
        proxy_pass              http://abgard/v1/auth;
        proxy_http_version      1.1;
        proxy_set_header        Connection "";
        proxy_pass_request_body off;
        proxy_set_header        Content-Length "";
        proxy_set_header        X-Abgard-Client-IP $remote_addr;
        proxy_set_header        Authorization "Bearer <check token>";
        proxy_connect_timeout   50ms;
        proxy_send_timeout      50ms;
        proxy_read_timeout      100ms;
        error_page 500 502 503 504 = @abgard_fail_open;
    }

    location @abgard_fail_open { internal; return 204; }
    location @abgard_denied {
        internal;
        if ($ag_action = "throttle") { return 429; }
        return 403;
    }
}

server {   # the backup upstream: always allow
    listen 127.0.0.1:8091;
    location / { return 204; }
}
```

Why each piece is there:

- **Statuses.** `auth_request` allows on 2xx and passes only 401 and 403 to the client;
  any other subrequest status is an error (nginx docs). So abgard answers 204 or 403 and
  names the action in `X-Abgard-Action`; nginx turns `throttle` into 429.
- **Fail open.** `error_page 500 502 503 504` inside the subrequest location turns
  "abgard unreachable, slow or erroring" into allow. The nginx docs do not describe this
  case; the e2e test proves it: abgard stopped, frozen, or without Redis all let clean
  traffic through.
- **Backup upstream.** nginx ignores `max_fails` when a group has one server, so
  without the backup every request waits for the connect timeout while abgard is down
  (measured: 53 ms each). With it, only the first request waits; the rest are answered
  by the local backup (measured: under 2 ms) for `fail_timeout`.
- **Address, not name.** nginx resolves upstream names at start and refuses to start
  if the name does not resolve, which would make abgard a start dependency.
- **Client IP.** Configure `set_real_ip_from` for your edge (Cloudflare ranges with
  `real_ip_header CF-Connecting-IP`) so `$remote_addr` is the real client. abgard
  trusts `X-Abgard-Client-IP` only from addresses in its `trusted_proxies`.
- **Misconfiguration.** A wrong token or an untrusted nginx address gets 503 from
  abgard, which nginx turns into allow. The site stays up; abgard counts it in
  `abgard_auth_misconfigured_total` and logs an error. Alert on that metric.

Measured on Docker Desktop (Windows host, includes port forwarding): 1,000 sequential
requests through nginx with the check, p50 1.0 ms, p99 1.7–2.1 ms.

### Seeing fail-open

abgard cannot report its own outage, so watch it from outside:

- nginx log: the example `log_format` writes `ag_status=$upstream_status` of the
  subrequest; anything but 204/403 means abgard failed open for that request.
- Prometheus: alert on `up{job="abgard"} == 0` and on increases of
  `abgard_fail_open_total`.

## 2. Fallback deny file

abgard writes active, enforced IP blocks to a `geo` include:

```nginx
geo $abgard_denied {
    default 0;
    include /etc/nginx/abgard/*.conf;   # matches nothing until the file exists
}
server {
    location / {
        if ($abgard_denied) { return 403; }
        ...
    }
}
```

- Written atomically (temporary file, fsync, rename); only rewritten when the content
  changes. Dry-run writes `deny.conf.dryrun`, which the `*.conf` include ignores.
- Every value is re-parsed as an IP or prefix before writing; prefixes wider than
  IPv4 /24 or IPv6 /48 are dropped.
- The kill switch writes an empty list.
- nginx must reload to see changes. abgard cannot signal nginx (different container,
  no shell), so the example `start.sh` polls the file every 2 s, runs `nginx -t` and
  reloads. On a host install, use a systemd path unit or cron with `nginx -t && nginx -s reload`.
- It keeps blocking while abgard is down: the e2e test stops abgard and the blocked IP
  still gets 403.
