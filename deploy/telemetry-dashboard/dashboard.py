#!/usr/bin/env python3
"""Oxidation telemetry dashboard. Tailscale-only, aggregate-only, no IPs stored/shown."""
import json, os, collections, datetime, hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

BIND = os.environ.get("OX_DASH_BIND", "100.70.0.1")
PORT = int(os.environ.get("OX_DASH_PORT", "8798"))
STORE = os.environ.get("OX_TELEMETRY_STORE", "/home/ubuntu/oxidation-telemetry/data/records.log")

# Schema v2 failure_reason enum (opt-in, coarse, no free text)
FAILURE_REASONS = ["none","bootloader","kernel-panic","init-failed","disk-full","network",
 "update-rollback","secure-boot","installer","driver","unknown"]

# Legacy clients reported the EL platform version (VERSION_ID=10) as
# os_version instead of the Oxidation release. Map those records to
# the release they actually were; the receiver now dedupes by
# install_id/day and current clients report 1.0.0 directly.
LEGACY_VERSION = {"10": "1.0.0", "10.0": "1.0.0"}

def version_label(r):
    v = LEGACY_VERSION.get(str(r.get("os_version", "unknown")),
                           str(r.get("os_version", "unknown")))
    codename = str(r.get("codename") or "azure")
    return f"{v} ({codename.title()})" if v != "unknown" else v

def load():
    # One record per install id per receipt day, last write wins:
    # collapse duplicates from pre-dedup receivers so aggregates
    # never overcount installs. The id itself is hashed in memory
    # only (distinct-install estimate) and never stored or shown.
    by_key = {}
    order = []
    try:
        with open(STORE) as f:
            for line in f:
                line=line.strip()
                if not line: continue
                day,_,payload=line.partition(" ")
                if day == "deleted": continue  # tombstone, not a record
                try: r=json.loads(payload)
                except Exception: continue
                # store day is epoch-days; show an ISO date, never a timestamp
                try: r["_day"]=datetime.date(1970,1,1).fromordinal(
                        datetime.date(1970,1,1).toordinal()+int(day)).isoformat()
                except Exception: r["_day"]=day
                install_id = r.pop("install_id", None)  # never surface identifiers
                r["_install"] = (hashlib.sha256(install_id.encode()).hexdigest()[:16]
                                 if install_id else None)
                r["os_version"] = version_label(r)
                key = (r["_day"], r["_install"], len(order) if not install_id else 0)
                if key not in by_key: order.append(key)
                by_key[key] = r
    except FileNotFoundError:
        pass
    return [by_key[k] for k in order]

def agg(recs):
    def cnt(key, default="unknown"):
        c=collections.Counter(str(r.get(key,default)) for r in recs)
        return dict(sorted(c.items()))
    days=collections.Counter(r["_day"] for r in recs)
    boot=[r for r in recs if r.get("boot_success") in (True,False)]  # "unknown" is not a failure
    upd=[r for r in recs if r.get("update_success") in (True,False)]
    # Distinct installs in the window, from in-memory id hashes only;
    # records without an id each count once. Ids are never output.
    installs = len({r.get("_install") or id(r) for r in recs})
    return {
      "total_records": len(recs),
      "opt_in_installs_estimate": installs,
      "by_day": dict(sorted(days.items())),
      "by_version": cnt("os_version"), "by_codename": cnt("codename","azure"),
      "by_arch": cnt("arch"), "by_channel": cnt("update_channel","beta"),
      "by_hardware": cnt("hardware_class"),
      "boot_success_rate": (sum(1 for r in boot if r["boot_success"] is True)/len(boot)) if boot else None,
      "boot_reports": len(boot),
      "update_success_rate": (sum(1 for r in upd if r["update_success"] is True)/len(upd)) if upd else None,
      "failure_reasons": cnt("failure_reason","none"),
      "beta_goal": {"target_users":10,"note":"Beta win: 10 users, diverse systems, no errors, nothing breaks."},
    }

PAGE = """<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Oxidation Telemetry — Azure (beta)</title>
<style>
:root{--ink:#0b1f22;--paper:#eef6f5;--turq:#17b8a6;--card:#ffffff}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,sans-serif;background:var(--paper);color:var(--ink)}
header{background:var(--ink);color:var(--paper);padding:20px 28px;display:flex;gap:16px;align-items:center}
h1{margin:0;font-size:22px}.sub{opacity:.75;font-size:13px;margin-top:4px}
main{padding:20px 28px;max-width:1100px;margin:auto}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px}
.card{background:var(--card);border:2px solid var(--ink);border-radius:10px;padding:16px}
.card h2{font-size:13px;text-transform:uppercase;letter-spacing:.08em;margin:0 0 10px;color:var(--turq)}
.big{font-size:34px;font-weight:700}
.bar{display:flex;align-items:center;gap:8px;margin:5px 0;font-size:13px}
.bar i{display:block;height:12px;background:var(--turq);min-width:2px}
.bar span{width:110px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
select,button{font:inherit;padding:6px 10px;border:2px solid var(--ink);background:var(--card);border-radius:6px}
.note{font-size:13px;opacity:.8;margin-top:16px}
</style></head><body>
<header>
<svg width=46 height=46 viewBox="0 0 100 100" aria-label="Oxidation hexagon logo">
<polygon points="50,4 90,27 90,73 50,96 10,73 10,27" fill=none stroke="#eef6f5" stroke-width=7/>
<path d="M50 4 L90 27" stroke="#17b8a6" stroke-width=11 stroke-linecap="round"/></svg>
<div><h1>Oxidation Telemetry</h1><div class=sub>Beta codename <b>Azure</b> · private, Tailscale-only · opt-in aggregates · no IPs, no identifiers</div></div>
</header><main>
<p><label>Filter version <select id=fv><option value="">all</option></select></label>
<label>arch <select id=fa><option value="">all</option></select></label>
<label>channel <select id=fc><option value="">all</option></select></label>
<button id=refresh>Refresh</button></p>
<div class=grid id=grid></div>
<p class=note id=note></p>
<p class=note>Schema v2 adds opt-in <code>boot_success</code>, coarse <code>failure_reason</code> enum,
<code>update_channel</code> and <code>codename</code>. No hostname, IP, username, free text, or timestamps beyond receipt day.
Beta win condition: 10 users on diverse systems, no errors, nothing breaks.</p>
</main><script>
const $=id=>document.getElementById(id);
function bars(obj){const m=Math.max(1,...Object.values(obj));return Object.entries(obj).map(
 ([k,v])=>`<div class=bar><span>${k}</span><i style="width:${Math.round(v/m*120)}px"></i>${v}</div>`).join('')||'<i>no data yet</i>'}
function card(t,body){return `<section class=card><h2>${t}</h2>${body}</section>`}
async function load(){
 const q=new URLSearchParams();for(const [id,k] of [['fv','version'],['fa','arch'],['fc','channel']])
   if($(id).value)q.set(k,$(id).value);
 const d=await (await fetch('/api/stats?'+q)).json();
 for(const [id,obj] of [['fv',d.by_version],['fa',d.by_arch],['fc',d.by_channel]]){
   const cur=$(id).value;$(id).innerHTML='<option value="">all</option>'+
     Object.keys(obj).map(k=>`<option ${k===cur?'selected':''}>${k}</option>`).join('');}
 $('grid').innerHTML=
  card('Opt-in installs (est.)',`<div class=big>${d.opt_in_installs_estimate}</div>${d.total_records} deduped records`)+
  card('Installs by day',bars(d.by_day))+card('Version',bars(d.by_version))+
  card('Codename',bars(d.by_codename))+card('Architecture',bars(d.by_arch))+
  card('Update channel',bars(d.by_channel))+card('Hardware class',bars(d.by_hardware))+
  card('Boot success',d.boot_success_rate==null?'<i>no v2 boot reports yet</i>':
    `<div class=big>${Math.round(d.boot_success_rate*100)}%</div>${d.boot_reports} reports`)+
  card('Update success',d.update_success_rate==null?'<i>no data yet</i>':
    `<div class=big>${Math.round(d.update_success_rate*100)}%</div>`)+
  card('Crash / boot failure reason',bars(d.failure_reasons));
 $('note').textContent=d.total_records?'Live aggregate from telemetry store.':
   'No opt-in records yet — dashboard is live and will populate as beta users opt in.';
}
$('refresh').onclick=load;for(const id of ['fv','fa','fc'])$(id).onchange=load;load();
</script></body></html>"""

class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass  # no access log, no IPs
    def do_GET(self):
        u=urlparse(self.path)
        if u.path=="/healthz":
            body=b'{"ok":true}'; ct="application/json"
        elif u.path=="/api/stats":
            q=parse_qs(u.query); recs=load()
            for param,key in [("version","os_version"),("arch","arch"),("channel","update_channel")]:
                if param in q: recs=[r for r in recs if str(r.get(key,"beta" if key=="update_channel" else ""))==q[param][0]]
            body=json.dumps(agg(recs)).encode(); ct="application/json"
        elif u.path=="/":
            body=PAGE.encode(); ct="text/html; charset=utf-8"
        else:
            self.send_response(404); self.end_headers(); return
        self.send_response(200); self.send_header("Content-Type",ct)
        self.send_header("Content-Length",str(len(body))); self.end_headers()
        self.wfile.write(body)

if __name__=="__main__":
    ThreadingHTTPServer((BIND,PORT),H).serve_forever()
