# Overview
banserv is a utility for banning ip addresses remotely with fail2ban or similar tools. banserv listens on an authenticated UDP socket for ban requests, and when it receives them it will emit a log line for fail2ban to parse.

# Configuration
Configuration is via toml. Banserv looks for a config.toml in its working directory.

```toml
# A 256 bit base64 encoded HMAC key. Use 'banserv generate-hmac-key' to generate one
hmac_key = "QKdKvi9nWyhJ53l+nRXjNcfZcJw2UtGTJa3N4nqA0ow="

# Address to listen on; not required for client mode
listen_address = "127.0.0.1:9999"

# Address to send ban requests to; not required for server mode
remote_address = "127.0.0.1:9999"
```

# Server mode
Running `banserv` without arguments starts it in server mode. Banserv will listen on an authenticated UDP socket, and when a valid ban request is received it will output log lines like this:
```
2026-12-12T05:22:48Z ban 1.2.3.4
2026-12-12T05:23:25Z ban 2001:db8:85a3::8a2e:370:7334
```

Configure fail2ban or similar software to watch this log and ban the offending ip addresses.

# Client mode
Running `banserv ban --ip-address <IP>` will send a ban request packet to the configured server. This supports ipv4 and ipv6.

# Example Fail2ban config
On your front door:
```INI
# /etc/fail2ban/filter.d/banserv.conf
[INCLUDES]
before = common.conf

[Definition]
_daemon = banserv
failregex = ^%(__prefix_line)sban <HOST>(?:\s.*)?$
ignoreregex =
journalmatch = _SYSTEMD_UNIT=banserv.service

# /etc/fail2ban/jail.d/banserv.local
[banserv]
enabled = true
filter = banserv
backend = systemd
bantime = 1w
findtime = 1d
maxretry = 1
banaction = ufw
banaction_allports = ufw
```

On your backend server:
```INI
# /etc/fail2ban/action.d/banserv.conf
[Definition]
norestored = 1
actionban = /usr/local/bin/banserv ban --ip-address="<ip>"
```

Now jails on the backend server can remotely ban ip addresses on the front door server by using the banserv action.
