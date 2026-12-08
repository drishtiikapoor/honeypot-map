# Honeypot Project Checklist

Mark a task done by changing `[ ]` to `[x]`.

## Hour 1: Run it on your laptop (fake data)
- [ ] Open a terminal in the `honeypot-map` folder
- [ ] Create a virtual environment: `python -m venv .venv`
- [ ] Install packages: `.venv\Scripts\pip install -r api\requirements.txt`
- [ ] Terminal 1: start fake attacks: `.venv\Scripts\python fake_attacks.py`
- [ ] Terminal 2: start the app (see README "Run locally")
- [ ] Open http://localhost:8000 and check the globe shows red arcs
- [ ] Read `api/app.py` and make sure you roughly understand each part

## Hour 2: Set up the AWS server
- [ ] Launch a **new** EC2 instance: Ubuntu 24.04, t2.micro or t3.micro (free tier)
- [ ] Download the key pair (.pem file) and keep it safe
- [ ] Security group: port 22 from Anywhere (honeypot)
- [ ] Security group: port 80 from Anywhere (website)
- [ ] Security group: port 22222 from **My IP** only (your real SSH)
- [ ] SSH in: `ssh -i key.pem ubuntu@<server-ip>`
- [ ] Move real SSH to port 22222 (README step 3)
- [ ] Open a **new** terminal and test `ssh -i key.pem -p 22222 ubuntu@<server-ip>` works
- [ ] Only then close the old terminal

## Hour 3: Start the honeypot
- [ ] Push the project to GitHub (don't upload the `.venv` folder)
- [ ] On the server: install Docker: `curl -fsSL https://get.docker.com | sudo sh`
- [ ] `git clone` your repo and `cd honeypot-map`
- [ ] Edit `SERVER_LAT` / `SERVER_LNG` in `docker-compose.yml` to your AWS region
- [ ] Run: `sudo docker compose up -d --build`
- [ ] Check both containers are running: `sudo docker compose ps`
- [ ] Open `http://<server-ip>` in your browser
- [ ] Test yourself: `ssh root@<server-ip>`, type any password, and check it appears on the globe
- [ ] Watch real attacks arrive: `sudo docker compose logs -f cowrie`

## Hour 4: Make it yours
- [ ] Change the title and colours in `api/static/index.html`
- [ ] Wait for real bots and check the first real attack appears on the map
- [ ] Write in the README which AWS region and instance you used
- [ ] Commit and push your changes to GitHub

## Hour 5: Show it off
- [ ] Take a screenshot of the globe with real attacks
- [ ] Record a 20-30 second screen GIF/video
- [ ] Add the screenshot to the top of your README
- [ ] Add the project to your portfolio website (screenshot + live link + GitHub link)
- [ ] Add to resume: "SSH Honeypot with Real-Time Attack Visualization (AWS, Docker, Python)"
- [ ] Post on LinkedIn with the GIF

## After 1 week
- [ ] Note the totals (attacks, countries, top password) and update your resume numbers
- [ ] Optional: add Discord alerts or HTTPS (README "Ideas to extend")
- [ ] Stop the EC2 instance if you're not using it, to stay within the free tier
