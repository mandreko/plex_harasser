# plex_harasser

Do you have any Plex users that just annoyingly play files all day and all night? Family members that you may have invited, and then never heard from again? Coworkers you added just to be friends, but then left that company? Do you also enjoy being passive-aggressive instead of actually confronting these individuals? Then this script may be useful to you!

This is an extremely quickly written daemon that monitors a Plex server and randomly disconnects streams for targeted users, simulating network issues. When they reconnect, it does it again. Eventually, they'll get the picture, and stop using your server.

## Setup

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp config.yaml.example config.yaml   # or edit config.yaml directly
.venv/bin/python3 plex_harasser.py
```

## Configuration

All settings live in `config.yaml`.

### Plex connection

```yaml
plex:
  url: "http://192.168.1.100:32400"
  token: "your-plex-token-here"
```

Get your token: Plex Web → Settings → Troubleshooting → "Download a Copy of Your Plex Database",
then open the XML and find `authToken`. See also:
https://support.plex.tv/articles/204059436-finding-an-authentication-token-x-plex-token/

### Targets

```yaml
harassment:
  targets:
    - "username1"
    - "username2"
```

Usernames are case-insensitive and must match the Plex account username (not display name).

### Timing

| Setting | Default | Description |
|---|---|---|
| `poll_interval` | `10` | Seconds between session checks |
| `initial_delay_min` | `30` | Min seconds before first disconnect after a session is detected |
| `initial_delay_max` | `120` | Max seconds before first disconnect |
| `reconnect_delay_min` | `15` | Min seconds before disconnect after a reconnect |
| `reconnect_delay_max` | `90` | Max seconds before disconnect after a reconnect |

### Disconnect methods

Set via `disconnect_method`. Three options:

| Method | What the user sees | Notes |
|---|---|---|
| `silent` | Generic playback error or buffering | Default. Kills transcode session; falls back to iptables for direct play |
| `iptables` | Connection drops entirely | Requires root/sudo on the Plex host |
| `notify` | Plex dialog: "X asked to stop your playback" | No special permissions needed |

---

## iptables mode — security considerations

> **Warning: both iptables configuration options described below carry serious security
> implications. Read this section carefully before enabling them.**

When `disconnect_method` is `silent` or `iptables`, the script needs to run `iptables`
on the host that the Plex clients connect *to* — typically the Plex server itself.
If `plex_harasser` runs on a different machine, it must reach that host via SSH.

There are two ways to make this work, both with significant trade-offs.

---

### Option A: SSH as root

Set `iptables_ssh_target` to `root@your-plex-host` in `config.yaml`.

```yaml
iptables_ssh_target: "root@plex.example.com"
```

**What this requires:**

- Root SSH login enabled on the Plex server (`PermitRootLogin yes` in `sshd_config`)
- A passwordless SSH key trusted by the root account on that host

**Why this is dangerous:**

Enabling root SSH login is strongly discouraged in any environment. The private key used
by this script has unrestricted root access to your Plex server. If the machine running
`plex_harasser` is compromised, or the private key is leaked, an attacker has full root
access to your Plex server with no further barriers — they can read all files, install
backdoors, pivot to other systems on your network, or destroy the machine entirely.

**This option is not recommended.**

---

### Option B: Passwordless sudo for iptables

Create a dedicated user on the Plex server (e.g. `plexkiller`) and grant it passwordless
`sudo` access scoped to `iptables` only.

Set `iptables_ssh_target` to that user:

```yaml
iptables_ssh_target: "plexkiller@plex.example.com"
```

Add the following to `/etc/sudoers` on the Plex server (use `visudo`):

```
plexkiller ALL=(ALL) NOPASSWD: /sbin/iptables
```

**Why this is still dangerous:**

`iptables` is a privileged network control tool. Unrestricted access to it is effectively
root-equivalent for network purposes. With this grant, the `plexkiller` account can:

- Block any IP from reaching the server, including legitimate admin or monitoring traffic
- Drop or redirect all inbound/outbound connections
- Isolate the server from the network entirely
- In some configurations, chain into other privilege escalation paths

The attack surface is narrower than Option A — a compromised key cannot read files or
install software directly — but the blast radius for a network-level attack is still
severe. Anyone who obtains the SSH private key can disrupt all network connectivity to
your Plex server.

**This option is less dangerous than Option A, but should still be treated with care.**

---

### Mitigations if you use either option

Regardless of which option you choose, consider the following:

- **Restrict SSH access by IP.** Use `AllowUsers plexkiller@192.168.1.0/24` in `sshd_config`
  to limit which source IPs may authenticate, so the key is useless from outside your network.
- **Use a dedicated SSH keypair** for this script only. Never reuse a key that is also used
  for interactive logins or other automation.
- **Store the private key with tight permissions** (`chmod 600`) and never commit it to
  version control.
- **Scope the sudoers rule tighter** if your OS supports it. Some versions of `sudo` allow
  argument-level restrictions, e.g. only permitting `-I INPUT` and `-D INPUT` operations.
  This is complex to get right and may break on `sudo` updates, but reduces the surface
  further.
- **Monitor SSH logins** on the Plex server (`journalctl -u ssh` or `/var/log/auth.log`)
  so unexpected access is visible.

---

## CLI flags

```
usage: plex_harasser.py [-h] [-c CONFIG] [-v] [--test]

options:
  -h, --help            show this help message and exit
  -c, --config CONFIG   Path to config file (default: config.yaml)
  -v, --verbose         Enable debug logging
  --test                Override delays to 5-15s initial / 3-8s reconnect for fast testing
```

## Running as a daemon (systemd)

Create `/etc/systemd/system/plex-harasser.service`:

```ini
[Unit]
Description=plex_harasser
After=network.target

[Service]
Type=simple
User=youruser
WorkingDirectory=/path/to/plex_harasser
ExecStart=/path/to/plex_harasser/.venv/bin/python3 plex_harasser.py
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
```

Then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now plex-harasser
sudo journalctl -fu plex-harasser
```
