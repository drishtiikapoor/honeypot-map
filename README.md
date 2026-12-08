# Live SSH Attack Map

A honeypot on AWS that records real SSH attacks from internet bots and shows them live on a 3D globe.

```
 Internet bots ──SSH :22──▶ Cowrie honeypot (Docker) ──JSON log──▶ FastAPI
                                                                    │  geolocate IPs (ip-api.com)
                                                                    │  aggregate stats
 Browser ◀──── 3D globe (Globe.gl) ◀──── /api/state ◀───────────────┘
```

**Stack:** AWS EC2 · Docker Compose · Cowrie · Python/FastAPI · Globe.gl

**Live demo:** http://16.179.188.46

## My deployment
- **Region:** AWS Sydney (`ap-southeast-2`)
- **Instance:** `t3.micro`, Ubuntu 24.04 (free tier)
- **Ports:** 22 = honeypot (Cowrie), 80 = globe website, 22222 = real SSH (my IP only)

## Run locally (fake data)

```powershell
python -m venv .venv; .venv\Scripts\pip install -r api\requirements.txt
.venv\Scripts\python fake_attacks.py          # terminal 1
cd api; $env:COWRIE_LOG="..\demo.json"; ..\.venv\Scripts\python -m uvicorn app:app --port 8000   # terminal 2
```
Open http://localhost:8000

## Deploy to AWS (~1 hour)

1. **Launch EC2**: Ubuntu 24.04, `t3.micro` or `t2.micro` (free tier). Use a **new, separate** instance and keep nothing important on it.
2. **Security group inbound rules:**
   - `22` from anywhere (this is the honeypot)
   - `80` from anywhere (the website)
   - `22222` from **My IP only** (your real SSH)
3. **Move your real SSH to port 22222 first**, before starting the honeypot:
   ```bash
   sudo sed -i 's/^#\?Port .*/Port 22222/' /etc/ssh/sshd_config
   # Ubuntu 24.04 uses socket activation:
   sudo mkdir -p /etc/systemd/system/ssh.socket.d
   # (Ubuntu's ssh.socket is IPv6-only per address, so list IPv4 and IPv6 explicitly)
   printf '[Socket]\nListenStream=\nListenStream=0.0.0.0:22222\nListenStream=[::]:22222\n' | sudo tee /etc/systemd/system/ssh.socket.d/port.conf
   sudo systemctl daemon-reload && sudo systemctl restart ssh.socket ssh
   ```
   Open a **new** terminal and confirm `ssh -p 22222 ubuntu@<ip>` works before you close the old one.
4. **Install Docker and start:**
   ```bash
   curl -fsSL https://get.docker.com | sudo sh
   git clone <your-repo> && cd honeypot-map
   # edit SERVER_LAT / SERVER_LNG in docker-compose.yml to your AWS region
   sudo docker compose up -d --build
   ```
5. Open `http://<ec2-ip>`. Bots usually show up within 5 to 30 minutes.

## Safety notes
- Cowrie is a *fake* shell. Attackers never get a real shell on the host.
- Attacker IPs are masked (`1.2.3.x`) before being shown publicly.
- SSH forwarding is disabled in Cowrie, so attackers can't use the honeypot as a proxy to reach other machines.
- Containers drop all Linux capabilities, can't gain privileges, have memory limits, and the API runs as a non-root user.
- Docker logs and bot downloads are size-capped so the disk can't fill up.
- Cowrie runs on its own network (`br-trap`). `ops/firewall.sh` blocks it from opening **any** new connection (internet, private ranges, AWS metadata, the host), so it can't be used as a proxy or to fetch pages. Bot download URLs are still logged. Install with `sudo sh ops/install.sh`, which also adds a daily cleanup timer, caps the journal at 200 MB, and hardens the real SSH (no root, no forwarding, only `ubuntu`).
- The API trims long usernames/passwords/commands and caps its top-lists, so junk from bots can't grow memory forever. IPv6 addresses are masked too.
- Only watch: never scan or "hack back" at attacker IPs.
- ip-api.com's free tier is for non-commercial use only and allows about 15 batch requests/min.

## Ideas to extend
- Persist events in SQLite so stats survive restarts
- Send Prometheus metrics to the Grafana dashboard from the DevOps project
- Discord alert when someone logs in successfully or runs `wget`
- HTTPS + domain via Caddy
