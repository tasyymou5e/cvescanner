"""Local vulnerability database built from public bulk feeds.

Sources
  nvd    NVD CVE JSON 2.0 data feeds     https://nvd.nist.gov/vuln/data-feeds
  cveorg CVE List V5 bulk download        https://www.cve.org/downloads
  stig   DISA SRG/STIG Library Compilation https://www.cyber.mil/stigs/compilations
  kev    CISA Known Exploited Vulnerabilities catalog
         https://www.cisa.gov/known-exploited-vulnerabilities-catalog
"""

import gzip
import io
import json
import os
import re
import shutil
import sqlite3
import threading
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from datetime import UTC, datetime, timedelta

import ijson

DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "vulndb.sqlite")
TMP_DIR = os.path.join(DATA_DIR, "tmp")
UA = "cvescanner/1.0 (+local vulnerability scanner)"

NVD_BASE = "https://nvd.nist.gov/feeds/json/cve/2.0"
CVELIST_RELEASE_API = "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest"
STIG_BASE = "https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip"
# CISA's own feed, then CISA's GitHub mirror of the same file
KEV_URLS = [
    os.environ.get("KEV_URL")
    or "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]

# ASD STIG rules that scan results map onto: by STIG ID, with a title fallback in case IDs change
STIG_MAP = {
    "secrets": (["APSC-DV-003110"], ["must not contain embedded authentication data"]),
    "vulns": (["APSC-DV-002630"], ["security-relevant software updates and patches must be kept up to date"]),
}


def _stig_category(stig_id, title):
    t = (title or "").lower()
    for cat, (ids, titles) in STIG_MAP.items():
        if stig_id in ids or any(x in t for x in titles):
            return cat
    return None


STATE = {"running": False, "source": "", "message": "", "log": [], "error": None}
_LOCK = threading.Lock()


# ------------------------------------------------------------------ db ----
def connect():
    os.makedirs(DATA_DIR, exist_ok=True)
    con = sqlite3.connect(DB_PATH, timeout=60)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    return con


def init_db():
    con = connect()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS nvd(
      cve_id TEXT PRIMARY KEY, published TEXT, modified TEXT, status TEXT, description TEXT,
      cvss_version TEXT, cvss_score REAL, cvss_severity TEXT, cvss_vector TEXT, cwe TEXT,
      kev_added TEXT, kev_due TEXT, kev_action TEXT, kev_name TEXT);
    CREATE TABLE IF NOT EXISTS cveorg(
      cve_id TEXT PRIMARY KEY, state TEXT, published TEXT, updated TEXT, cna TEXT, title TEXT,
      description TEXT, score REAL, severity TEXT, vector TEXT, score_source TEXT,
      ssvc_exploitation TEXT, ssvc_automatable TEXT, ssvc_impact TEXT, kev_added TEXT);
    CREATE TABLE IF NOT EXISTS kev(
      cve_id TEXT PRIMARY KEY, vendor TEXT, product TEXT, name TEXT, date_added TEXT,
      description TEXT, action TEXT, due_date TEXT, ransomware TEXT, notes TEXT, cwes TEXT);
    CREATE TABLE IF NOT EXISTS stig_benchmarks(file TEXT PRIMARY KEY, name TEXT, version TEXT);
    CREATE TABLE IF NOT EXISTS stig_rules(
      vid TEXT PRIMARY KEY, rule_id TEXT, stig_id TEXT, severity TEXT, title TEXT, cci TEXT,
      benchmark TEXT, benchmark_version TEXT, category TEXT);
    CREATE TABLE IF NOT EXISTS feed_status(
      source TEXT PRIMARY KEY, updated_at TEXT, version TEXT, records INTEGER, detail TEXT);
    """)
    con.commit()
    con.close()


def feed_status():
    init_db()
    con = connect()
    rows = {r["source"]: dict(r) for r in con.execute("SELECT * FROM feed_status")}
    con.close()
    return rows


def _set_status(con, source, version, records, detail=""):
    con.execute(
        "INSERT OR REPLACE INTO feed_status VALUES(?,?,?,?,?)",
        (source, datetime.now(UTC).isoformat(timespec="seconds"), version, records, detail),
    )
    con.commit()


def _log(msg):
    with _LOCK:
        STATE["message"] = msg
        STATE["log"].append(f"[{datetime.now():%H:%M:%S}] {msg}")
        STATE["log"] = STATE["log"][-200:]
    print(f"[feeds] {msg}", flush=True)


# ------------------------------------------------------------ download ----
def _request(url, method="GET"):
    return urllib.request.Request(url, method=method, headers={"User-Agent": UA})


def _exists(url):
    try:
        with urllib.request.urlopen(_request(url, "HEAD"), timeout=30) as r:
            return r.status == 200
    except urllib.error.URLError:
        return False


def _download(url, dest, label):
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    for attempt in range(3):
        try:
            with urllib.request.urlopen(_request(url), timeout=120) as r, open(dest, "wb") as f:
                total = int(r.headers.get("Content-Length") or 0)
                done, last = 0, 0
                while True:
                    chunk = r.read(1 << 20)
                    if not chunk:
                        break
                    f.write(chunk)
                    done += len(chunk)
                    if total and time.time() - last > 2:
                        last = time.time()
                        with _LOCK:
                            STATE["message"] = f"Downloading {label}: {done >> 20} / {total >> 20} MB"
            return dest
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            _log(f"Download failed ({e}); retry {attempt + 1}/3")
            time.sleep(5 * (attempt + 1))
    raise RuntimeError(f"Could not download {url}")


# ----------------------------------------------------------------- NVD ----
def _nvd_row(c):
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    ver = score = sev = vec = None
    m = c.get("metrics") or {}
    for key, v in (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        lst = m.get(key) or []
        if lst:
            pick = next((x for x in lst if x.get("type") == "Primary"), lst[0])
            d = pick.get("cvssData") or {}
            ver, score, vec = v, d.get("baseScore"), d.get("vectorString")
            sev = d.get("baseSeverity") or pick.get("baseSeverity")
            break
    cwes = []
    for w in c.get("weaknesses") or []:
        for d in w.get("description") or []:
            val = d.get("value", "")
            if val.startswith("CWE-") and val not in cwes:
                cwes.append(val)
    return (
        c["id"],
        c.get("published"),
        c.get("lastModified"),
        c.get("vulnStatus"),
        desc,
        ver,
        score,
        (sev or "").upper() or None,
        vec,
        ", ".join(cwes),
        c.get("cisaExploitAdd"),
        c.get("cisaActionDue"),
        c.get("cisaRequiredAction"),
        c.get("cisaVulnerabilityName"),
    )


def update_nvd(force_full=False):
    con = connect()
    st = con.execute("SELECT * FROM feed_status WHERE source='nvd'").fetchone()
    # version holds the date of the last full import; the modified feed only spans 8 days
    recent = False
    if st and st["version"]:
        try:
            recent = datetime.now() - datetime.strptime(st["version"], "%Y-%m-%d") < timedelta(days=7)
        except ValueError:
            pass
    if force_full or not recent:
        feeds = [str(y) for y in range(2002, datetime.now().year + 1)] + ["modified"]
        mode = "full"
    else:
        feeds = ["modified"]  # covers the last 8 days of changes
        mode = "incremental"
    _log(f"NVD: {mode} update ({len(feeds)} feed files)")
    total = 0
    for name in feeds:
        url = f"{NVD_BASE}/nvdcve-2.0-{name}.json.gz"
        path = _download(url, os.path.join(TMP_DIR, f"nvd-{name}.json.gz"), f"NVD {name}")
        batch, n = [], 0
        with gzip.open(path, "rb") as f:
            for item in ijson.items(f, "vulnerabilities.item", use_float=True):
                batch.append(_nvd_row(item["cve"]))
                if len(batch) >= 2000:
                    con.executemany("INSERT OR REPLACE INTO nvd VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", batch)
                    n += len(batch)
                    batch = []
        if batch:
            con.executemany("INSERT OR REPLACE INTO nvd VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", batch)
            n += len(batch)
        con.commit()
        os.remove(path)
        total += n
        _log(f"NVD {name}: {n} CVEs")
    count = con.execute("SELECT COUNT(*) FROM nvd").fetchone()[0]
    kev = con.execute("SELECT COUNT(*) FROM nvd WHERE kev_added IS NOT NULL").fetchone()[0]
    full_date = datetime.now().strftime("%Y-%m-%d") if mode == "full" else st["version"]
    _set_status(con, "nvd", full_date, count, f"last run {mode}; {kev} in CISA KEV")
    con.close()
    _log(f"NVD done: {count} CVEs in database")


# ------------------------------------------------------------- CVE.org ----
def _cvss_from_metrics(metrics):
    for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
        for m in metrics or []:
            d = m.get(key)
            if d and d.get("baseScore") is not None:
                return (
                    d.get("baseScore"),
                    (d.get("baseSeverity") or "").upper() or None,
                    d.get("vectorString"),
                )
    return None, None, None


def _cveorg_row(rec):
    meta = rec.get("cveMetadata") or {}
    cont = rec.get("containers") or {}
    cna = cont.get("cna") or {}
    desc = next(
        (d.get("value") for d in cna.get("descriptions") or [] if (d.get("lang") or "").startswith("en")), ""
    )
    if not desc and cna.get("rejectedReasons"):
        desc = cna["rejectedReasons"][0].get("value", "")
    score, sev, vec = _cvss_from_metrics(cna.get("metrics"))
    src = "CNA" if score is not None else None
    exp = auto = impact = kev = None
    for adp in cont.get("adp") or []:
        if (adp.get("providerMetadata") or {}).get("shortName") != "CISA-ADP":
            continue
        if score is None:
            score, sev, vec = _cvss_from_metrics(adp.get("metrics"))
            src = "CISA-ADP" if score is not None else None
        for m in adp.get("metrics") or []:
            o = m.get("other") or {}
            if o.get("type") == "ssvc":
                for opt in (o.get("content") or {}).get("options") or []:
                    exp = opt.get("Exploitation", exp)
                    auto = opt.get("Automatable", auto)
                    impact = opt.get("Technical Impact", impact)
            elif o.get("type") == "kev":
                kev = (o.get("content") or {}).get("dateAdded")
    return (
        meta.get("cveId"),
        meta.get("state"),
        meta.get("datePublished"),
        meta.get("dateUpdated"),
        meta.get("assignerShortName"),
        cna.get("title"),
        desc,
        score,
        sev,
        vec,
        src,
        exp,
        auto,
        impact,
        kev,
    )


def update_cveorg(force=False):
    con = connect()
    with urllib.request.urlopen(_request(CVELIST_RELEASE_API), timeout=60) as r:
        rel = json.load(r)
    asset = next(
        (a for a in rel.get("assets", []) if a["name"].endswith("_all_CVEs_at_midnight.zip.zip")), None
    )
    if not asset:
        raise RuntimeError("No full CVE List baseline found in latest cvelistV5 release")
    version = asset["name"].split("_")[0]
    st = con.execute("SELECT version FROM feed_status WHERE source='cveorg'").fetchone()
    if st and st["version"] == version and not force:
        _log(f"CVE.org: already at {version}")
        return
    _log(f"CVE.org: downloading CVE List baseline {version} ({asset['size'] >> 20} MB)")
    outer = _download(asset["browser_download_url"], os.path.join(TMP_DIR, "cvelist.zip.zip"), "CVE List")
    inner_path = os.path.join(TMP_DIR, "cves.zip")
    with zipfile.ZipFile(outer) as oz:
        inner_name = next(n for n in oz.namelist() if n.endswith(".zip"))
        with oz.open(inner_name) as src, open(inner_path, "wb") as dst:
            shutil.copyfileobj(src, dst, 1 << 20)
    os.remove(outer)
    _log("CVE.org: importing records")
    n, batch = 0, []
    with zipfile.ZipFile(inner_path) as z:
        names = [x for x in z.namelist() if re.search(r"CVE-\d{4}-\d+\.json$", x)]
        for name in names:
            try:
                batch.append(_cveorg_row(json.loads(z.read(name))))
            except Exception:
                continue
            if len(batch) >= 5000:
                con.executemany("INSERT OR REPLACE INTO cveorg VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", batch)
                con.commit()
                n += len(batch)
                batch = []
                with _LOCK:
                    STATE["message"] = f"CVE.org: imported {n} / {len(names)}"
    if batch:
        con.executemany("INSERT OR REPLACE INTO cveorg VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", batch)
        n += len(batch)
    con.commit()
    os.remove(inner_path)
    count = con.execute("SELECT COUNT(*) FROM cveorg").fetchone()[0]
    _set_status(con, "cveorg", version, count, f"release {rel.get('tag_name')}")
    con.close()
    _log(f"CVE.org done: {count} records")


# ---------------------------------------------------------------- STIG ----
MONTHS = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
]


def find_stig_url():
    if os.environ.get("STIG_URL"):
        return os.environ["STIG_URL"]
    d = datetime.now()
    for back in range(0, 18):
        y, m = d.year, d.month - back
        while m <= 0:
            m += 12
            y -= 1
        url = f"{STIG_BASE}/U_SRG-STIG_Library_{MONTHS[m - 1]}_{y}.zip"
        if _exists(url):
            return url
    raise RuntimeError("Could not locate the SRG-STIG Library Compilation; set STIG_URL")


def _parse_xccdf(data):
    root = ET.fromstring(data)
    ns = {"x": root.tag.split("}")[0].strip("{")}
    title = root.findtext("x:title", default="", namespaces=ns)
    ver = root.findtext("x:version", default="", namespaces=ns)
    rel = root.findtext("x:plain-text[@id='release-info']", default="", namespaces=ns)
    m = re.search(r"Release:\s*(\d+)", rel)
    version = f"V{ver}R{m.group(1)}" if m else ver
    rules = []
    for g in root.iter(f"{{{ns['x']}}}Group"):
        r = g.find("x:Rule", ns)
        if r is None:
            continue
        ccis = [i.text for i in r.findall("x:ident", ns) if (i.text or "").startswith("CCI-")]
        rules.append(
            {
                "vid": g.get("id"),
                "rule_id": r.get("id"),
                "severity": r.get("severity"),
                "stig_id": r.findtext("x:version", default="", namespaces=ns),
                "title": r.findtext("x:title", default="", namespaces=ns),
                "cci": ", ".join(ccis),
            }
        )
    return title, version, rules


def _walk_zip(z, prefix=""):
    """Yield (name, bytes) for every file, descending into nested zips."""
    for info in z.infolist():
        if info.is_dir():
            continue
        name = prefix + info.filename
        data = z.read(info)
        if name.lower().endswith(".zip"):
            yield name, None
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as nz:
                    yield from _walk_zip(nz, name + "/")
            except zipfile.BadZipFile:
                pass
        else:
            yield name, data


def update_stig(force=False):
    con = connect()
    url = find_stig_url()
    version = url.rsplit("/", 1)[-1]
    st = con.execute("SELECT version FROM feed_status WHERE source='stig'").fetchone()
    if st and st["version"] == version and not force:
        _log(f"STIG: already at {version}")
        return
    _log(f"STIG: downloading {version}")
    path = _download(url, os.path.join(TMP_DIR, "stig.zip"), "STIG compilation")
    _log("STIG: indexing benchmarks")
    benches, xccdf, asd = [], [], None
    with zipfile.ZipFile(path) as z:
        for name, data in _walk_zip(z):
            low = name.lower()
            if data is None:
                base = name.rsplit("/", 1)[-1]
                m = re.match(r"U_(.+?)_(V\d+R\d+)", base)
                if m and ("stig" in base.lower() or "srg" in base.lower()):
                    benches.append((base, m.group(1).replace("_", " "), m.group(2)))
                continue
            if low.endswith("xccdf.xml"):
                # one XCCDF per STIG/SRG benchmark: read title + version from its header
                head = data[:20000].decode("utf-8", "ignore")
                t = re.search(r"<(?:\w+:)?title[^>]*>([^<]+)</", head)
                v = re.search(r"<(?:\w+:)?version[^>]*>([^<]+)</", head)
                r = re.search(r"Release:\s*(\d+)", head)
                ver = f"V{v.group(1).strip()}R{r.group(1)}" if v and r else (v.group(1).strip() if v else "")
                xccdf.append((name.rsplit("/", 1)[-1], (t.group(1).strip() if t else name), ver))
                if ("asd" in low or "application_security" in low) and "stig" in low:
                    asd = data
    if not asd:
        raise RuntimeError("Application Security and Development STIG not found in compilation")
    title, bver, rules = _parse_xccdf(asd)
    # prefer the XCCDF headers (one per benchmark); fall back to nested zip names
    benches = list({b[0]: b for b in (xccdf or benches)}.values())
    con.execute("DELETE FROM stig_benchmarks")
    con.executemany("INSERT OR REPLACE INTO stig_benchmarks VALUES(?,?,?)", benches)
    con.execute("DELETE FROM stig_rules")
    for r in rules:
        cat = _stig_category(r["stig_id"], r["title"])
        con.execute(
            "INSERT OR REPLACE INTO stig_rules VALUES(?,?,?,?,?,?,?,?,?)",
            (r["vid"], r["rule_id"], r["stig_id"], r["severity"], r["title"], r["cci"], title, bver, cat),
        )
    _set_status(con, "stig", version, len(benches), f"{title} {bver}: {len(rules)} rules")
    con.commit()
    con.close()
    os.remove(path)
    _log(f"STIG done: {len(benches)} benchmarks, ASD {bver} with {len(rules)} rules")


# ----------------------------------------------------------- CISA KEV ----
def update_kev(force=False):
    """Load the CISA KEV catalog (one JSON file, about 1 MB) into the kev table."""
    con = connect()
    data, err = None, None
    for url in KEV_URLS:
        try:
            with urllib.request.urlopen(_request(url), timeout=60) as r:
                data = json.load(r)
            if not isinstance(data.get("vulnerabilities"), list):
                raise ValueError("no 'vulnerabilities' list in the file")
            break
        except (urllib.error.URLError, TimeoutError, ConnectionError, ValueError) as e:
            err, data = e, None
            _log(f"CISA KEV: {url} failed ({e})")
    if data is None:
        raise RuntimeError(f"Could not download the KEV catalog: {err}")
    version = data.get("catalogVersion") or data.get("dateReleased") or ""
    st = con.execute("SELECT version FROM feed_status WHERE source='kev'").fetchone()
    if st and st["version"] == version and not force:
        _log(f"CISA KEV: already at {version}")
        _set_status(
            con, "kev", version, con.execute("SELECT COUNT(*) FROM kev").fetchone()[0], _kev_detail(con)
        )
        return
    rows = []
    for v in data["vulnerabilities"]:
        cid = (v.get("cveID") or "").strip()
        if not re.fullmatch(r"CVE-\d{4}-\d+", cid):
            continue
        rows.append(
            (
                cid,
                v.get("vendorProject"),
                v.get("product"),
                v.get("vulnerabilityName"),
                v.get("dateAdded"),
                v.get("shortDescription"),
                v.get("requiredAction"),
                v.get("dueDate"),
                v.get("knownRansomwareCampaignUse"),
                v.get("notes"),
                ", ".join(v.get("cwes") or []),
            )
        )
    with con:
        con.execute("DELETE FROM kev")
        con.executemany("INSERT OR REPLACE INTO kev VALUES(?,?,?,?,?,?,?,?,?,?,?)", rows)
    _set_status(con, "kev", version, len(rows), _kev_detail(con))
    _log(f"CISA KEV: {len(rows)} known exploited CVEs (catalog {version})")
    con.close()


def _kev_detail(con):
    n = con.execute("SELECT COUNT(*) FROM kev WHERE ransomware='Known'").fetchone()[0]
    return f"{n} used in ransomware campaigns"


# ------------------------------------------------------------- runner ----
UPDATERS = {"nvd": update_nvd, "cveorg": update_cveorg, "stig": update_stig, "kev": update_kev}


def run_update(sources, force=False):
    with _LOCK:
        if STATE["running"]:
            return False
        STATE.update(running=True, error=None, log=[], message="Starting")

    def work():
        try:
            init_db()
            for s in sources:
                STATE["source"] = s
                try:
                    UPDATERS[s](force)
                except Exception as e:
                    _log(f"{s}: FAILED - {e}")
                    STATE["error"] = f"{s}: {e}"
        finally:
            shutil.rmtree(TMP_DIR, ignore_errors=True)
            STATE.update(running=False, source="", message="Idle")
            _log("Update finished")

    threading.Thread(target=work, daemon=True).start()
    return True


def start_scheduler(hours, sources):
    """Update feeds on start (if stale) and every `hours` hours."""
    if hours <= 0:
        return

    # The CVE List baseline is ~700 MB, so refresh it weekly; NVD's modified feed is small
    interval = {
        "nvd": hours,
        "stig": hours,
        # the KEV catalog is small and CISA adds to it several times a week
        "kev": min(hours, float(os.environ.get("KEV_UPDATE_HOURS", "6"))),
        "cveorg": max(hours, float(os.environ.get("CVEORG_UPDATE_HOURS", "168"))),
    }

    def loop():
        time.sleep(15)
        while True:
            st = feed_status()
            stale = [
                s
                for s in sources
                if s not in st
                or datetime.now(UTC) - datetime.fromisoformat(st[s]["updated_at"])
                > timedelta(hours=interval.get(s, hours))
            ]
            if stale:
                run_update(stale)
            time.sleep(1800)

    threading.Thread(target=loop, daemon=True).start()


# --------------------------------------------------------------- query ----
def lookup(cve_ids):
    """Return {cve_id: {"nvd": ..., "cveorg": ..., "kev": ...}} for the IDs found locally."""
    ids = sorted({c for c in cve_ids if c})
    if not ids or not os.path.exists(DB_PATH):
        return {}
    con = connect()
    out = {}
    for i in range(0, len(ids), 500):
        chunk = ids[i : i + 500]
        q = ",".join("?" * len(chunk))
        for r in con.execute(f"SELECT * FROM nvd WHERE cve_id IN ({q})", chunk):
            out.setdefault(r["cve_id"], {})["nvd"] = dict(r)
        for r in con.execute(f"SELECT * FROM cveorg WHERE cve_id IN ({q})", chunk):
            out.setdefault(r["cve_id"], {})["cveorg"] = dict(r)
        for r in con.execute(f"SELECT * FROM kev WHERE cve_id IN ({q})", chunk):
            out.setdefault(r["cve_id"], {})["kev"] = dict(r)
    con.close()
    return out


def stig_rules(category=None):
    if not os.path.exists(DB_PATH):
        return []
    con = connect()
    rows = [dict(r) for r in con.execute("SELECT * FROM stig_rules ORDER BY stig_id")]
    con.close()
    out = []
    for r in rows:
        r["category"] = _stig_category(r["stig_id"], r["title"])
        if r["category"] and (category is None or r["category"] == category):
            out.append(r)
    return out
