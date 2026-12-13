# Live SSH Attack Map

A honeypot on AWS that records real SSH attacks from internet bots and shows them live on a 3D globe.

![Live attack globe](docs/demo-small.gif)

**Status:** The honeypot ran on AWS from 8 to 13 December 2026 and is now shut down. The recording above is from the live server.  
**Stack:** AWS EC2 · Docker Compose · Cowrie · Python/FastAPI · Globe.gl

## How it works
```
 Internet bots ──SSH :22──▶ Cowrie honeypot ──JSON log──▶ FastAPI (geolocate + stats)
 Browser ◀──── 3D globe ◀──── /api/state ◀──────────────────────┘
```
Bots connect to a fake SSH server (Cowrie), which logs every login attempt and command. A Python API reads the log, geolocates each IP and serves live stats to the globe.

**Deployment:** AWS Sydney (`ap-southeast-2`), `t3.micro`, Ubuntu 24.04.

## Security
- Cowrie is a fake shell. Attackers never touch the real host.
- Cowrie sits on an isolated Docker network with an egress firewall, so it can't reach the internet, AWS metadata or the host.
- Containers drop all capabilities and have memory/PID limits; the API is read-only and non-root.
- Real SSH runs on a different port, open to my IP only.
- Attacker IPs are masked (`1.2.3.x`) before being shown publicly.

## Run locally (fake data)
```powershell
python -m venv .venv; .venv\Scripts\pip install -r api\requirements.txt
.venv\Scripts\python fake_attacks.py          # terminal 1
cd api; $env:COWRIE_LOG="..\demo.json"; ..\.venv\Scripts\python -m uvicorn app:app --port 8000   # terminal 2
```
Open http://localhost:8000

<details>
<summary><b>Deploy to AWS</b></summary>

1. Launch a **new, separate** Ubuntu 24.04 EC2 instance (`t3.micro`). Security group: `22` and `80` from anywhere, `22222` from **My IP** only.
2. Move real SSH to port 22222 **before** starting the honeypot:
   ```bash
   sudo sed -i 's/^#\?Port .*/Port 22222/' /etc/ssh/sshd_config
   sudo mkdir -p /etc/systemd/system/ssh.socket.d
   printf '[Socket]\nListenStream=\nListenStream=0.0.0.0:22222\nListenStream=[::]:22222\n' | sudo tee /etc/systemd/system/ssh.socket.d/port.conf
   sudo systemctl daemon-reload && sudo systemctl restart ssh.socket ssh
   ```
   Check `ssh -p 22222 ubuntu@<ip>` works in a new terminal before closing the old one.
3. Install Docker and start:
   ```bash
   curl -fsSL https://get.docker.com | sudo sh
   git clone <your-repo> && cd honeypot-map
   # set SERVER_LAT / SERVER_LNG in docker-compose.yml to your region
   sudo docker compose up -d --build
   sudo sh ops/install.sh   # egress firewall, daily cleanup, SSH hardening
   ```
4. Open `http://<ec2-ip>`. Scanners appear within hours; password-guessing bots usually within 1–3 days.

Only watch: never scan or "hack back" at attacker IPs. ip-api.com's free tier is for non-commercial use.
</details>
