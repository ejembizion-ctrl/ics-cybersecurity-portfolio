# How to Push These Projects to GitHub

## Step 1: Create a GitHub account (if you don't have one)
Go to https://github.com/signup — use your real name or a professional username.

---

## Step 2: Create a new repository on GitHub

1. Log in to GitHub
2. Click the **+** button (top right) → **New repository**
3. Name it: `ics-cybersecurity-portfolio`
4. Description: `ICS/OT security research: anomaly detection, Modbus protocol analysis, and CVE threat intelligence`
5. Set to **Public** (so professors can see it)
6. Do NOT initialise with README (you already have one)
7. Click **Create repository**

---

## Step 3: Install Git (if not already installed)

**Windows:** Download from https://git-scm.com/download/win  
**Mac:** Run `xcode-select --install` in Terminal  
**Linux/Ubuntu:** `sudo apt install git`

---

## Step 4: Set up Git on your computer

Open your terminal (Command Prompt / Terminal / Git Bash) and run:

```bash
git config --global user.name "Your Full Name"
git config --global user.email "your.email@example.com"
```

---

## Step 5: Push the projects

Copy the project folder to your computer, then run these commands:

```bash
# Go into the project folder
cd path/to/ics_projects

# Initialise git
git init

# Add all files
git add .

# First commit
git commit -m "Initial commit: ICS cybersecurity research portfolio

Three projects covering:
- ML anomaly detection for ICS sensor streams (Isolation Forest)
- Modbus TCP protocol analysis and intrusion detection
- ICS CVE threat intelligence dashboard with risk scoring"

# Connect to your GitHub repo (replace YOUR_USERNAME)
git remote add origin https://github.com/YOUR_USERNAME/ics-cybersecurity-portfolio.git

# Push
git branch -M main
git push -u origin main
```

---

## Step 6: Make your GitHub profile look good

1. Go to your GitHub profile
2. Click **Edit profile** → Add your name, a bio, and a profile photo
3. Pin the `ics-cybersecurity-portfolio` repo to your profile

**Good bio example:**
> Chemical Engineer turned cybersecurity researcher. MSc IT (Cybersecurity) — specialising in ICS/OT security and AI-driven threat detection. PhD applicant.

---

## Step 7: Link it in your applications

In your CV, add:
```
GitHub: github.com/YOUR_USERNAME
Projects: ICS Cybersecurity Portfolio — ics/scada anomaly detection, Modbus IDS, threat intelligence
```

In your SOP, you can reference:
> "I have developed practical tools in this area, including an ML-based anomaly detector for ICS sensor streams and a Modbus protocol analyzer, available at github.com/YOUR_USERNAME"

---

## Optional Improvements (to do over time)

- Add a `tests/` folder with unit tests for each project
- Add a GitHub Actions workflow (`.github/workflows/test.yml`) to auto-run tests
- Create a Jupyter notebook version of Project 1 with plots inline (very impressive for PhD applications)
- Write a 1–2 page technical blog post about one project and link it in the README
