import argparse,csv,json,html
from pathlib import Path
from collections import defaultdict,Counter
from datetime import datetime,timezone

RULES={"brute_force":5,"port_scan":8,"outbound_bytes":5000000,
"suspicious":["mimikatz.exe","nc.exe","ncat.exe","powershell-encoded"],
"malware":["eicar","trojan","ransomware","malware"],
"ioc":["203.0.113.66","198.51.100.77"]}

def load_events(path):
 p=Path(path)
 if p.suffix.lower()==".csv":
  with p.open(encoding="utf-8",newline="") as f: return list(csv.DictReader(f))
 out=[]
 for n,line in enumerate(p.read_text(encoding="utf-8").splitlines(),1):
  if line.strip():
   try: out.append(json.loads(line))
   except json.JSONDecodeError as e: raise ValueError(f"Invalid JSON line {n}: {e}")
 return out

def finding(rule,title,severity,desc,ev,actions):
 return {"id":rule,"title":title,"severity":severity,"description":desc,"event_count":len(ev),
 "source_ips":sorted({str(x.get("src_ip")) for x in ev if x.get("src_ip")}),
 "hosts":sorted({str(x.get("hostname")) for x in ev if x.get("hostname")}),
 "evidence":ev[:10],"recommended_actions":actions,"status":"OPEN"}

def analyze(events):
 out=[]; auth=defaultdict(list); ports=defaultdict(set); volume=defaultdict(int)
 for e in events:
  typ=str(e.get("event_type","")).lower(); ip=str(e.get("src_ip","unknown"))
  if typ in ("auth_failure","login_failed","authentication_failure"): auth[ip].append(e)
  if typ in ("connection_attempt","network_connection","firewall_deny") and e.get("dest_port") not in (None,""): ports[ip].add(str(e["dest_port"]))
  if typ in ("outbound_transfer","network_connection"):
   try: volume[ip]+=int(e.get("bytes_out",0) or 0)
   except: pass
  text=" ".join(str(e.get(k,"")) for k in ("process","message","file","signature")).lower()
  if any(x in text for x in RULES["suspicious"]):
   out.append(finding("SUSPICIOUS_PROCESS","Suspicious process indicator","HIGH",text[:200],[e],["Preserve endpoint logs.","Validate process path, signer, parent process, and user.","Use approved endpoint isolation procedures if confirmed."]))
  if any(x in text for x in RULES["malware"]):
   out.append(finding("MALWARE_INDICATOR","Malware-related indicator","HIGH",text[:200],[e],["Do not execute the referenced file.","Review endpoint protection telemetry.","Quarantine only through approved tools."]))
  if e.get("src_ip") in RULES["ioc"] or e.get("dest_ip") in RULES["ioc"]:
   out.append(finding("THREAT_INTEL_MATCH","Local training IOC match","CRITICAL","Event matches a documentation-only lab indicator.",[e],["Validate against trusted current intelligence.","Correlate DNS, proxy, firewall, and endpoint events.","Block only after validation and approval."]))
 for ip,ev in auth.items():
  if len(ev)>=RULES["brute_force"]: out.append(finding("BRUTE_FORCE","Repeated authentication failures","HIGH",f"{len(ev)} failures from {ip}.",ev,["Review targeted accounts and subsequent successful logins.","Check MFA and account protection.","Escalate or restrict source after validation."]))
 for ip,ps in ports.items():
  if len(ps)>=RULES["port_scan"]:
   ev=[e for e in events if str(e.get("src_ip"))==ip and str(e.get("dest_port")) in ps]
   out.append(finding("PORT_SCAN","Possible port scanning","MEDIUM",f"{ip} contacted {len(ps)} distinct ports.",ev,["Correlate firewall and IDS/IPS alerts.","Confirm whether source is an approved scanner.","Apply network policy if unauthorized."]))
 for ip,total in volume.items():
  if total>=RULES["outbound_bytes"]:
   ev=[e for e in events if str(e.get("src_ip"))==ip and e.get("event_type") in ("outbound_transfer","network_connection")]
   out.append(finding("HIGH_OUTBOUND_VOLUME","Unusually high outbound data volume","HIGH",f"{total} outbound bytes from {ip}; volume alone does not prove exfiltration.",ev,["Identify destination, protocol, user, and purpose.","Compare with normal host behaviour.","Preserve proxy, firewall, DNS, and endpoint evidence."]))
 rank={"CRITICAL":4,"HIGH":3,"MEDIUM":2,"LOW":1}
 out.sort(key=lambda x:rank[x["severity"]],reverse=True)
 return out

def main():
 ap=argparse.ArgumentParser(description="Defensive SOC event analyzer")
 ap.add_argument("--input",required=True);ap.add_argument("--output",default="reports")
 a=ap.parse_args(); events=load_events(a.input); findings=analyze(events)
 dest=Path(a.output);dest.mkdir(parents=True,exist_ok=True)
 counts=Counter(x["severity"] for x in findings)
 report={"generated_at":datetime.now(timezone.utc).isoformat(),"events_analyzed":len(events),"incident_count":len(findings),"severity_summary":dict(counts),"incidents":findings,"analyst_note":"Synthetic lab output; findings require human validation."}
 (dest/"incident_report.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
 rows="".join(f"<tr><td>{x['severity']}</td><td>{html.escape(x['title'])}</td><td>{x['id']}</td><td>{x['event_count']}</td><td>{html.escape(x['description'])}</td></tr>" for x in findings)
 page=f"""<!doctype html><html><head><meta charset="utf-8"><title>SOC Dashboard</title><style>body{{font:15px Arial;margin:32px;background:#f3f6f9;color:#203247}}h1{{color:#173750}}table{{border-collapse:collapse;width:100%;background:white}}td,th{{padding:10px;border-bottom:1px solid #ddd;text-align:left}}th{{background:#173750;color:white}}.note{{padding:14px;background:#fff2cf}}</style></head><body><h1>Security Incident Detection and Analysis</h1><p>Events analyzed: {len(events)} | Incidents: {len(findings)}</p><table><tr><th>Severity</th><th>Finding</th><th>Rule</th><th>Events</th><th>Summary</th></tr>{rows}</table><p class=note>Training dataset only. Validate all alerts before action.</p></body></html>"""
 (dest/"dashboard.html").write_text(page,encoding="utf-8")
 print(f"Events analyzed: {len(events)}\\nIncidents found: {len(findings)}")
 for x in findings: print(f"[{x['severity']}] {x['id']}: {x['title']}")
 print(f"Reports saved: {dest.resolve()}")
 return 0
if __name__=="__main__": raise SystemExit(main())
