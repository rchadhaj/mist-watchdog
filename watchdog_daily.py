#!/usr/bin/env python3
"""
watchdog_daily.py — scheduled runner for Customer Health Watchdog.

Clouds are discovered from orgs/<cloud>.txt (one org_id per line). Each
cloud's token comes from env var MIST_TOKEN_<CLOUD>, e.g. MIST_TOKEN_GC4.

Stages: collect each cloud -> render one dashboard -> summarize -> email.
Email is optional: if SMTP_HOST is unset the run still completes and the
dashboard is available as a workflow artifact.

Exit codes: 0 = all clouds OK; 1 = any cloud failed, render failed, or the
org-count floor was not met. Non-zero turns the Actions run red, which
triggers GitHub's own failure notification — alerting works without SMTP.

Env:
  MIST_TOKEN_<CLOUD>   required per orgs/<cloud>.txt
  MIN_ORGS             fail if fewer orgs scored (default 1)
  MIN_SWITCHES         render-time filter (default 20; 0 disables)
  MAIL_TO              comma-separated recipients
  SMTP_HOST/PORT/USER/PASS/FROM   optional; email skipped if SMTP_HOST unset
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time
import zipfile
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
import smtplib

ROOT = Path(__file__).resolve().parent
WATCHDOG = ROOT / "health_watchdog.py"
ORGS_DIR = ROOT / "orgs"
OUT_ROOT = ROOT / "out"

COLLECT_TIMEOUT = int(os.environ.get("COLLECT_TIMEOUT_SEC", "7200"))
RENDER_TIMEOUT = 600
SUBJECT_PREFIX = "[Mist Health Watchdog]"


def log(msg):
    print(f"[{datetime.now(timezone.utc):%H:%M:%S}Z] {msg}", flush=True)


UUID_RE = re.compile(r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")


def discover_clouds():
    """orgs/<cloud>.txt files containing at least one org_id. Files with only
    comments are skipped — health_watchdog treats an empty list as a load
    failure and falls back to interactive mode."""
    clouds = []
    for p in sorted(ORGS_DIR.glob("*.txt")):
        if any(UUID_RE.match(l.strip()) for l in p.read_text().splitlines()):
            clouds.append((p.stem, p))
        else:
            log(f"skip orgs/{p.name}: no org_ids")
    if not clouds:
        raise RuntimeError(f"no orgs/<cloud>.txt with org_ids in {ORGS_DIR}")
    return clouds


def collect(cloud, orgs_file, out_dir):
    token_env = f"MIST_TOKEN_{cloud.upper()}"
    token = os.environ.get(token_env, "").strip()
    if not token:
        raise RuntimeError(f"secret {token_env} is not set")

    out_json = out_dir / f"{cloud}.json"
    cmd = [sys.executable, str(WATCHDOG), str(orgs_file),
           "--cloud", cloud, "--save", str(out_json)]
    log(f"collect {cloud}")
    t0 = time.time()
    try:
        # stdin=DEVNULL: if the orgs file fails to load, health_watchdog
        # falls back to an interactive token prompt. Closed stdin makes
        # that fail immediately instead of hanging the job.
        r = subprocess.run(cmd, env=dict(os.environ, MIST_TOKEN=token),
                           stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=COLLECT_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"timed out after {COLLECT_TIMEOUT}s")
    # Keep the tail of collector output in the job log for debugging.
    print(r.stdout[-4000:], flush=True)
    if r.returncode != 0:
        raise RuntimeError(f"exit {r.returncode}: {r.stderr[-1500:].strip()}")
    if not out_json.exists():
        raise RuntimeError("no JSON written (0 orgs scored? check token)")
    log(f"  {cloud} done in {time.time() - t0:.0f}s")
    return out_json


def render(json_paths, out_html, min_switches):
    cmd = [sys.executable, str(WATCHDOG), "--render",
           *map(str, json_paths), "-o", str(out_html)]
    if min_switches:
        cmd += ["--min-switches", str(min_switches)]
    log("render")
    r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                       text=True, timeout=RENDER_TIMEOUT)
    if r.returncode != 0 or not out_html.exists():
        raise RuntimeError(f"render exit {r.returncode}: {r.stderr[-1500:]}")


def load_orgs(json_paths):
    orgs = {}
    for p in json_paths:
        for r in json.loads(Path(p).read_text()).get("results", []):
            if r.get("org_id"):
                orgs[r["org_id"]] = r      # last file wins, same as --render
    return list(orgs.values())


def summarize(rows, failed_clouds):
    by = lambda b: [r for r in rows if r.get("bucket") == b]
    crit, watch, healthy = by("Critical"), by("Watch"), by("Healthy")
    silent = [r for r in crit
              if (r.get("silence") or {}).get("tier") == "silent"]
    score = lambda r: r.get("composite_score", 0) or 0

    text = [f"Portfolio: {len(rows)} orgs", "",
            f"  Silently suffering : {len(silent)}",
            f"  Critical (<40)     : {len(crit)}",
            f"  Watch (40-69)      : {len(watch)}",
            f"  Healthy (>=70)     : {len(healthy)}", ""]
    md = [f"### {len(rows)} orgs — {len(silent)} silently suffering", "",
          "| Silently suffering | Critical | Watch | Healthy |",
          "|---:|---:|---:|---:|",
          f"| {len(silent)} | {len(crit)} | {len(watch)} | {len(healthy)} |", ""]

    if silent:
        text.append("Silently suffering (no support engagement):")
        md += ["**Silently suffering**", "", "| Score | Org |", "|---:|---|"]
        for r in sorted(silent, key=score)[:15]:
            text.append(f"  {score(r):>5.1f}  {r.get('org_name', '?')}")
            md.append(f"| {score(r):.1f} | {r.get('org_name', '?')} |")
        text.append(""); md.append("")

    if crit:
        text.append("Lowest 10 composite scores:")
        md += ["**Lowest 10**", "", "| Score | Org | Worst signal |",
               "|---:|---|---|"]
        for r in sorted(crit, key=score)[:10]:
            k, v = min((r.get("scores") or {}).items(),
                       key=lambda kv: kv[1], default=("?", 0))
            text.append(f"  {score(r):>5.1f}  {r.get('org_name', '?')}"
                        f"  (worst: {k} {v:.0f})")
            md.append(f"| {score(r):.1f} | {r.get('org_name', '?')} | {k} {v:.0f} |")
        text.append(""); md.append("")

    if failed_clouds:
        note = ("PARTIAL RUN — these clouds failed and are missing: "
                + ", ".join(f"{c} ({e})" for c, e in failed_clouds.items()))
        text.insert(0, note + "\n"); md.insert(0, f"> ⚠️ {note}\n")

    return "\n".join(text), "\n".join(md), len(silent)


def send_mail(subject, body, attachment=None, html_body=None):
    host = os.environ.get("SMTP_HOST", "").strip()
    to = [a.strip() for a in os.environ.get("MAIL_TO", "").split(",") if a.strip()]
    if not host or not to:
        log("email skipped (SMTP_HOST or MAIL_TO not set) — dashboard is in the run artifact")
        return
    port = int(os.environ.get("SMTP_PORT") or 587)
    user, pw = os.environ.get("SMTP_USER"), os.environ.get("SMTP_PASS")

    msg = EmailMessage()
    msg["Subject"] = f"{SUBJECT_PREFIX} {subject}"
    msg["From"] = os.environ.get("SMTP_FROM") or user
    msg["To"] = ", ".join(to)
    msg.set_content(body)
    if html_body:
        msg.add_alternative(html_body, subtype="html")
    if attachment:
        msg.add_attachment(Path(attachment).read_bytes(), maintype="application",
                           subtype="zip", filename=Path(attachment).name)

    log(f"email -> {len(to)} recipient(s)")
    with smtplib.SMTP(host, port, timeout=60) as s:
        s.ehlo()
        if port != 25:
            s.starttls(); s.ehlo()
        if user and pw:
            s.login(user, pw)
        s.send_message(msg)


def _out_dir():
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    d = OUT_ROOT / f"run-{today}"
    d.mkdir(parents=True, exist_ok=True)
    return today, d


def stage_collect(out_dir, min_switches):
    """Collect every cloud, render the dashboard, write the Actions summary,
    and persist state for the email stage. Returns the exit code."""
    min_orgs = int(os.environ.get("MIN_ORGS") or 1)
    started = time.time()

    # Trend baseline. health_watchdog reads/writes this file in the working
    # directory; on Actions it survives between runs only via the cache
    # steps. Log its state so a missing trend can be traced to a stage
    # rather than guessed at.
    baseline = Path("watchdog_previous_run.json")
    if baseline.exists():
        try:
            prev = json.loads(baseline.read_text())
            ages = [int(time.time()) - (v.get("ts") or 0)
                    for v in prev.values() if isinstance(v, dict) and v.get("ts")]
            age = f"{min(ages) / 3600:.1f}h old" if ages else "no timestamps"
            log(f"baseline: found, {len(prev)} org(s), newest {age}")
        except Exception as e:
            log(f"baseline: present but unreadable ({type(e).__name__}) — "
                f"trends will be missing this run")
    else:
        log("baseline: NOT FOUND — this run will report 'first run'. "
            "Expected on the very first run; otherwise the cache restore "
            "step did not find a saved state.")

    # One cloud failing doesn't discard the others.
    json_paths, failed = [], {}
    for cloud, orgs_file in discover_clouds():
        try:
            json_paths.append(collect(cloud, orgs_file, out_dir))
        except Exception as e:
            log(f"  {cloud} FAILED: {e}")
            failed[cloud] = str(e).splitlines()[0][:120]
    if not json_paths:
        log("all clouds failed"); return 1

    render(json_paths, out_dir / "dashboard.html", min_switches)
    rows = load_orgs(json_paths)

    # Floor check on every scored org — catches expired tokens that yield a
    # "successful" run with few or no orgs.
    if len(rows) < min_orgs:
        failed["floor"] = f"only {len(rows)} orgs scored, MIN_ORGS={min_orgs}"

    shown = [r for r in rows if (r.get("num_switches") or 0) >= min_switches]
    _, md, _ = summarize(shown, failed)
    if len(shown) != len(rows):
        md += (f"\n\n_{len(rows) - len(shown)} org(s) with fewer than "
               f"{min_switches} switches not shown (MIN_SWITCHES)._")
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a") as f:
            f.write(md + "\n\nDashboard: download the **dashboard** artifact below.\n")

    # Hand-off to the email stage, which runs after the artifact upload.
    (out_dir / "run_state.json").write_text(json.dumps({
        "json_paths": [str(p) for p in json_paths],
        "failed": failed,
        "run_minutes": round((time.time() - started) / 60, 1),
    }))
    # Did the collector write a fresh baseline for the next run?
    if baseline.exists():
        log(f"baseline: written ({baseline.stat().st_size:,} bytes) — "
            f"the cache save step must run for the next run to see it")
    else:
        log("baseline: collector wrote no state file — next run will have no trend")

    log("collect done" + (f" with failures: {list(failed)}" if failed else ""))
    return 1 if failed else 0


def stage_email(today, out_dir, min_switches):
    """Build and send the email from the state stage_collect left behind.
    ARTIFACT_URL (set by the workflow from the upload step) makes the
    dashboard button a direct download; otherwise it links to the run page."""
    state_file = out_dir / "run_state.json"
    if not state_file.exists():
        log("no run_state.json — collect stage did not complete; nothing to email")
        return 1
    state = json.loads(state_file.read_text())
    failed = state.get("failed") or {}
    rows = load_orgs(state["json_paths"])
    shown = [r for r in rows if (r.get("num_switches") or 0) >= min_switches]

    gh = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    repo = os.environ.get("GITHUB_REPOSITORY")
    run_id = os.environ.get("GITHUB_RUN_ID")
    repo_url = f"{gh}/{repo}" if repo else None
    run_url = f"{repo_url}/actions/runs/{run_id}" if repo and run_id else None
    artifact_url = (os.environ.get("ARTIFACT_URL") or "").strip() or None

    import email_report
    mail_text, mail_html, n_silent = email_report.build(
        shown, failed, run_url, repo_url, artifact_url=artifact_url,
        detail_limit=int(os.environ.get("EMAIL_DETAIL_LIMIT") or 15),
        hidden_small=len(rows) - len(shown), min_switches=min_switches,
        run_minutes=state.get("run_minutes"), today=today)
    (out_dir / "email_preview.html").write_text(mail_html)

    # Attachment off by default — the link replaces it, and external-sender
    # zip attachments are a common quarantine trigger.
    attach = None
    if (os.environ.get("ATTACH_DASHBOARD") or "").lower() == "true":
        attach = out_dir / f"watchdog-{today}.zip"
        with zipfile.ZipFile(attach, "w", zipfile.ZIP_DEFLATED) as z:
            z.write(out_dir / "dashboard.html", arcname=f"watchdog-{today}.html")

    # Title: EMAIL_TITLE variable if set; else the org name for a single-org
    # run; else portfolio counts.
    title = (os.environ.get("EMAIL_TITLE") or "").strip()
    if not title and len(shown) == 1:
        title = shown[0].get("org_name") or ""
    if not title:
        title = (f"{len(shown)} org{'' if len(shown) == 1 else 's'}, "
                 f"{n_silent} silently suffering")
    subject = f"{today} — {'PARTIAL — ' if failed else ''}{title}"
    send_mail(subject, mail_text, attach, html_body=mail_html)
    return 0


def main():
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--no-email", action="store_true",
                   help="collect and render only (email sent by a later --email-only step)")
    g.add_argument("--email-only", action="store_true",
                   help="send the email for today's already-collected run")
    args = ap.parse_args()

    today, out_dir = _out_dir()
    min_switches = int(os.environ.get("MIN_SWITCHES") or 20)

    if args.email_only:
        return stage_email(today, out_dir, min_switches)
    rc = stage_collect(out_dir, min_switches)
    if not args.no_email and (out_dir / "run_state.json").exists():
        stage_email(today, out_dir, min_switches)   # single-step local use
    return rc


if __name__ == "__main__":
    sys.exit(main())
