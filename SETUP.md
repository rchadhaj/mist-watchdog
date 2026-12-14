# Mist Health Watchdog — GitHub Actions setup

Runs weekday mornings, scores every org in `orgs/*.txt`, publishes the dashboard as a workflow artifact, and emails it once a sending path is configured.

## Repo layout

```
.github/workflows/watchdog.yml    scheduled run (weekdays 12:00 UTC) + manual trigger
.github/workflows/smtp-test.yml   manual SMTP diagnostic
orgs/<cloud>.txt                  one org_id per line; filename = cloud name
health_watchdog.py                scoring engine (unchanged)
drift_detector.py                 drift signal (unchanged)
watchdog_daily.py                 runner: collect -> render -> summarize -> email
smtp_test.py                      layered SMTP check
```

## 1. Create the repo

Create a **private** repo — in HPE's GitHub organization if one is available to you, not a personal account. The repo holds customer org IDs and its secrets hold Mist API tokens; keeping it under the company org also means it survives if ownership changes.

```bash
cd mist-watchdog
git init -b main
git add .
git commit -m "Initial watchdog scheduled runner"
git remote add origin git@github.com:<org>/mist-watchdog.git
git push -u origin main
```

Scheduled workflows only run from the default branch.

## 2. Add org lists

Put org IDs in `orgs/<cloud>.txt`, one per line. Comments (`#`) and blank lines are ignored; a file with no IDs is skipped. The filename must be the cloud short name (`global01`, `gc4`, `ac2`, `eu01`, …).

## 3. Add secrets and variables

Settings → Secrets and variables → Actions. Or with the `gh` CLI:

```bash
# Secrets — one token per cloud file, named MIST_TOKEN_<CLOUD uppercased>
gh secret set MIST_TOKEN_GLOBAL01
gh secret set MIST_TOKEN_GC4

# Variables (non-secret)
gh variable set MIN_SWITCHES --body 20
gh variable set MIN_ORGS --body 1      # raise after the first real run, see step 5
```

Tokens are cloud-scoped. A token from one cloud 403s on every org in another.

## 4. First run

Actions → **Mist Health Watchdog** → **Run workflow**. Leave *Send email* unchecked.

Check:
- **Run summary page** — org counts, silently suffering list, lowest 10.
- **Artifacts → dashboard** — `dashboard.html` plus per-cloud JSON.
- **Job log** — per-cloud timings. Use these to judge runtime against the 330-minute job limit.

## 5. Set the floor

Set `MIN_ORGS` to roughly half your real portfolio size:

```bash
gh variable set MIN_ORGS --body 150
```

An expired or revoked token produces a run that "succeeds" with few or no orgs. The floor turns that into a failed run.

## 6. Failure alerts

The run exits non-zero — and turns red — when any cloud fails, rendering fails, or the floor isn't met. GitHub notifies on failed workflow runs by default; confirm under your GitHub Settings → Notifications → Actions. This works with or without email configured.

## 7. Enable email (once IT confirms a sending path)

```bash
gh secret set SMTP_HOST
gh secret set SMTP_PORT      # usually 587
gh secret set SMTP_USER      # omit for unauthenticated relays
gh secret set SMTP_PASS
gh secret set SMTP_FROM
gh variable set MAIL_TO --body "dl-one@hpe.com,dl-two@hpe.com"
```

Then Actions → **SMTP test** → Run workflow with your own address. The output shows which layer fails, if any:

| Fails at | Meaning |
|---|---|
| 1. reachable | Relay isn't reachable from GitHub-hosted runners (internal-only). |
| 3. auth | SMTP AUTH disabled for the tenant/account, or wrong credentials — a policy question for IT. |
| 4 passes, nothing arrives | Accepted, then quarantined downstream (Proofpoint). Ask IT about allowlisting the sender. |

Once your own address works, test against the real distribution list before relying on the schedule — DLs often have their own sender restrictions.

Until `SMTP_HOST` and `MAIL_TO` are set, scheduled runs skip email and the dashboard is only in the artifact.

## Adding a cloud

1. Add `orgs/<cloud>.txt`.
2. `gh secret set MIST_TOKEN_<CLOUD>`.
3. Add one line to the `env:` block in `.github/workflows/watchdog.yml`:
   `MIST_TOKEN_<CLOUD>: ${{ secrets.MIST_TOKEN_<CLOUD> }}`

Step 3 is required — Actions only exposes secrets that are named explicitly.

## Changing the schedule

Edit `cron` in `watchdog.yml`. It's always UTC. GitHub may delay scheduled runs during high load.
