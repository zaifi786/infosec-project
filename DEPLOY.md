# Deploying the app (step by step)

Recommended host: **PythonAnywhere free account**. It is the only free option I found whose disk persists, which this
app needs (the signing keys and every vote live in SQLite files). Facts below come from the providers' own
documentation as of late November 2026; free tiers change, so glance at their pages before you commit.

| Host | Free tier fit |
|---|---|
| **PythonAnywhere (free)** | Persistent 512 MiB disk, HTTPS on `yourname.pythonanywhere.com`, 1 web app with 1 web worker, **100 CPU-seconds per day**, and the web app **expires after 1 month unless you extend it** (a button on the Web tab). Good fit. |
| Render (free) | **Not suitable as-is.** Free web services have an ephemeral filesystem: local SQLite files are lost on every redeploy, restart and idle spin-down (Render's docs say so). It would erase the keys and all votes. Its free Postgres would work, but this project does not include a Postgres backend. |
| Any VPS / Railway / Fly with a volume | Works: use `Procfile` + `gunicorn.conf.py`, mount the volume and point `BLINDSIG_DATA_DIR` at it. (Paid or trial credits on most; not tested by me.) |

## 1. Put the code on GitHub (required by the course)

```
git init
git add .
git status          # check that data/, keys/, .env, *.db and credentials*.csv are NOT listed
git commit -m "Initial commit: blind-signature feedback system"
git branch -M main
git remote add origin https://github.com/<your-user>/<your-repo>.git
git push -u origin main
```

* All three members should commit their own work under their own name (`git config user.name "..."`,
  `git config user.email "..."`). Commit as you actually work, in small pieces with clear messages.
* Add the repository link and the live URL to the Topic Selection Sheet **in your own group's row only**
  (editing other rows costs 2 marks).

## 2. PythonAnywhere

1. Create a free account at pythonanywhere.com. Your site will be `https://<username>.pythonanywhere.com`.
2. Open a **Bash console** and run (replace the URL):
   ```
   git clone https://github.com/<your-user>/<your-repo>.git blindsig-app
   cd blindsig-app
   python3.12 -m venv ~/venvs/blindsig        # use any Python 3 version (3.10+) the Web tab offers
   source ~/venvs/blindsig/bin/activate
   pip install -r requirements.txt
   ```
   If your repository folder has a different name, use that name everywhere below.
3. Generate three random secrets (run it three times, keep them somewhere safe):
   ```
   python -c "import secrets; print(secrets.token_urlsafe(32))"
   ```
4. **Web** tab, **Add a new web app**, choose **Manual configuration** and the same Python version.
   * *Virtualenv*: `/home/<username>/venvs/blindsig`
   * *Source code* and *Working directory*: `/home/<username>/blindsig-app`
   * Click the **WSGI configuration file** link, delete everything in it and paste the contents of
     `deploy/pythonanywhere_wsgi.py`. Fill in your username and the secrets (and an invite code, or `""` to turn
     self-registration off). Save.
5. Click the green **Reload** button and open your site. The first load generates the dean's signing key, so allow a
   few seconds.

**Never change `BLINDSIG_KEY_PASSPHRASE` afterwards**: the private keys in the database are encrypted with it, and
without it they cannot be decrypted. Keep a copy somewhere safe.

## 3. Student accounts

Two ways, both work on the live server (run them in the Bash console with the virtualenv active, from the project
folder, adding `--data-dir ~/blindsig-data`):

* **Invite code** (easiest for a class demo): tell classmates the code you set; they click *Create one with the class
  invite code* on the sign-in card.
* **Pre-made accounts:**
  ```
  python manage.py --data-dir ~/blindsig-data generate-students --count 40 --prefix cs --out credentials.csv
  python manage.py --data-dir ~/blindsig-data import-students my_students.csv     # id,password columns
  ```
  `credentials.csv` is the only place the generated passwords appear (the database keeps only hashes). Hand them out,
  then delete the file. Other commands: `list-students`, `remove-student ID`, `stats`, `backup --out backups/`.

## 4. Check it works (do this before telling anyone)

- [ ] The address bar shows `https://` (the browser's crypto needs a secure origin).
- [ ] The key card shows a fingerprint; the sign-in card does **not** show "Demo accounts".
- [ ] Create an account (or use a generated one), submit feedback, see the receipt on the Bulletin board.
- [ ] Submitting again with the same account is refused.
- [ ] Dean console: the wrong admin token is rejected; the right one shows 1 issued / 1 accepted.
- [ ] Open the site from a second device or browser: same fingerprint on the key card.

## 5. Running it for a week

* **Updating the code:** Bash console, `cd blindsig-app && git pull`, then press **Reload** on the Web tab.
  The database is outside the repository folder, so updates never touch it.
* **Expiry:** the free web app expires after one month; use the extend button on the Web tab. Put a reminder in
  your calendar.
* **CPU quota (100 CPU-seconds per day):** each student's visit costs a fraction of a CPU-second (password check,
  RSA signing, page loads). A class demo fits comfortably, but don't load-test the live site. If the quota runs
  out the site is throttled until the next day. `BLINDSIG_KEY_BITS=2048` signs about 3-4x faster than 3072.
* **Backups:** `python manage.py --data-dir ~/blindsig-data backup --out ~/backups`, then download the folder from
  the Files tab. Backups contain the encrypted keys: keep them private.
* **Rotating keys:** only from the Dean console, and only deliberately (it makes unsubmitted signatures unusable).

## 6. What the hosting provider can see (put this in your threat model)

The app itself never logs IP addresses or timestamps for `/api/submit`, stores no timestamps on ballots, and
returns ballots in random order. But PythonAnywhere (like any host) keeps its own web-server access logs, which
record IP and time for every request, including submissions. Anyone with access to those logs could try to match
"signed at 10:03" with "submitted at 10:04". Mitigations available to you: submit later (the signed ballot is saved
on the student's device and can be submitted at any time), more participants, and being explicit that network-level
anonymity (Tor, VPN) is outside the project's scope.

## 7. Other hosts (Procfile)

`Procfile` and `gunicorn.conf.py` start the app with `gunicorn run:app -c gunicorn.conf.py` (one worker, eight
threads, access log disabled). Set the same environment variables, make sure `BLINDSIG_DATA_DIR` is on a persistent
volume, and use HTTPS. I could not run gunicorn in my own test environment, so treat this path as untested.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `ModuleNotFoundError: No module named 'server'` | The `server` folder is not directly inside the project folder, or `PROJECT` in the WSGI file points to the wrong path. |
| Web tab shows an error page | Open the **Error log** link on the Web tab; the last lines name the problem. |
| `missing required environment variables` | A `BLINDSIG_*` line is missing in the WSGI file (the app refuses to start without the passphrase and JWT secret). |
| Sign-in works but signing fails with 500 | The key passphrase changed since the keys were created. Restore the old value. |
| "Cannot reach the server" in the UI after a long idle time | Press Reload on the Web tab, or check the 1-month expiry. |
| Windows: `$env:NAME="value"` not recognised in bash | PowerShell syntax only works in PowerShell; PythonAnywhere's console is bash. |
