"""Offline log parsing and incident triage for the JRBA synthetic dataset."""
import csv, ipaddress, os, re, sys
from datetime import datetime
import sec_utils

AUTH_RE = re.compile(r'^(\w{3}\s+\d{1,2} \d\d:\d\d:\d\d) (\S+) ([\w-]+)(?:\[(\d+)\])?: (.*)$')
ACCESS_RE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)"$')

def parse_auth_line(line, year=2026):
    m=AUTH_RE.match(line.rstrip("\r\n"))
    if not m: return None
    stamp,host,process,pid,msg=m.groups(); base=dict(ts=sec_utils.parse_syslog_ts(stamp,year),host=host,process=process,event=None,user=None,ip=None,port=None,method=None,invalid_user=False,command=None)
    x=re.search(r'Failed password for (invalid user )?(\S+) from ([\d.]+) port (\d+)',msg)
    if x:
        inv,user,ip,port=x.groups(); base.update(event="failed",user=user,ip=ip,port=int(port),method="password",invalid_user=bool(inv)); return base
    x=re.search(r'Accepted (password|publickey) for (\S+) from ([\d.]+) port (\d+)',msg)
    if x:
        method,user,ip,port=x.groups(); base.update(event="accepted",user=user,ip=ip,port=int(port),method=method); return base
    x=re.search(r'^(.+?)\s*:\s*TTY=.*?USER=root\s*;\s*COMMAND=(.+)$',msg)
    if x:
        base.update(event="sudo",user=x.group(1).strip(),command=x.group(2).strip()); return base
    x=re.search(r'new user: name=(\S+),',msg)
    if x: base.update(event="new_user",user=x.group(1)); return base
    return None

def load_auth(path="data/auth.log",year=2026):
    with open(path,encoding="utf-8") as f: return [e for line in f if (e:=parse_auth_line(line,year)) is not None]

def parse_access_line(line):
    m=ACCESS_RE.match(line.rstrip("\r\n"))
    if not m:return None
    ip,stamp,method,path,status,size,ref,agent=m.groups()
    try: ts=datetime.strptime(stamp.split()[0],"%d/%b/%Y:%H:%M:%S")
    except ValueError:return None
    return dict(ts=ts,ip=ip,method=method,path=path,status=int(status),size=0 if size=="-" else int(size),referrer=ref,agent=agent)

def load_access(path="data/access.log"):
    with open(path,encoding="utf-8") as f:return [e for line in f if (e:=parse_access_line(line)) is not None]

def auth_summary(events):
    fails=[e for e in events if e["event"]=="failed"]; counts={}
    for e in fails:counts[e["ip"]]=counts.get(e["ip"],0)+1
    return dict(failed=len(fails),accepted=sum(e["event"]=="accepted" for e in events),invalid_user=sum(e["invalid_user"] for e in fails),failed_ips=len(counts),top_failed_ips=sorted(counts.items(),key=lambda x:(-x[1],x[0]))[:5])

def compromised_logins(events,min_failures=5):
    failures={}; out=[]
    for e in sorted(events,key=lambda x:x["ts"]):
        ip=e.get("ip")
        if not ip or ipaddress.ip_address(ip) in ipaddress.ip_network("10.20.0.0/16"):continue
        if e["event"]=="failed":failures[ip]=failures.get(ip,0)+1
        elif e["event"]=="accepted" and e.get("method")=="password" and failures.get(ip,0)>=min_failures:
            out.append(dict(ts=e["ts"],ip=ip,user=e["user"],failures_before=failures[ip]))
    return out

def web_summary(requests):
    sc={}
    for r in requests:sc[r["status"]]=sc.get(r["status"],0)+1
    c={}
    for r in requests:
        if r["status"]==404:c[r["ip"]]=c.get(r["ip"],0)+1
    return dict(requests=len(requests),unique_ips=len({r["ip"] for r in requests}),status_counts=dict(sorted(sc.items())),client_errors=sum(n for s,n in sc.items() if 400<=s<500),server_errors=sum(n for s,n in sc.items() if s>=500),top_404_ips=sorted(c.items(),key=lambda x:(-x[1],x[0]))[:3])

def incident_timeline(auth_events,web_requests,ips):
    rows=[]
    for e in auth_events:
        if e.get("ip") in ips or e["event"] in ("sudo","new_user"):
            rows.append(dict(time=e["ts"],source="auth",ip=e.get("ip") or "-",activity=e["event"],detail=e.get("command") if e["event"]=="sudo" else e.get("user")))
    for r in web_requests:
        if r["ip"] in ips:rows.append(dict(time=r["ts"],source="web",ip=r["ip"],activity=f'{r["method"]} {r["status"]}',detail=r["path"]))
    rows.sort(key=lambda x:(x["time"],0 if x["source"]=="auth" else 1))
    out=[]
    for r in rows:
        if out and all(out[-1][k]==r[k] for k in ("source","ip","activity")):
            out[-1]["last"]=r["time"];out[-1]["count"]+=1
        else:out.append(dict(first=r["time"],last=r["time"],source=r["source"],ip=r["ip"],activity=r["activity"],count=1,detail=r["detail"]))
    return out

def write_timeline(rows,path="out/timeline.csv"):
    os.makedirs(os.path.dirname(path) or ".",exist_ok=True)
    with open(path,"w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=["first","last","source","ip","activity","count","detail"]);w.writeheader()
        for r in rows:w.writerow({**r,"first":r["first"].strftime("%Y-%m-%d %H:%M:%S"),"last":r["last"].strftime("%Y-%m-%d %H:%M:%S")})
    return path

def main(argv=None):
    a=load_auth();w=load_access();s=auth_summary(a);c=compromised_logins(a);ws=web_summary(w);tl=incident_timeline(a,w,{"203.0.113.45","203.0.113.77"})
    print(f'Auth events: {len(a)} (failed {s["failed"]}, accepted {s["accepted"]}, invalid-user tries {s["invalid_user"]})')
    print('Top failed IPs: '+', '.join(f'{ip} ({n})' for ip,n in s["top_failed_ips"][:3]))
    for x in c:print(f'Compromised: {x["user"]} from {x["ip"]} at {x["ts"]:%Y-%m-%d %H:%M:%S} (after {x["failures_before"]} failures)')
    print(f'Web requests: {ws["requests"]} from {ws["unique_ips"]} IPs; 4xx {ws["client_errors"]}, 5xx {ws["server_errors"]}')
    if ws["top_404_ips"]:
        ip,n=ws["top_404_ips"][0];print(f'Top 404 IP: {ip} ({n})')
    write_timeline(tl);print(f'Timeline: {len(tl)} rows saved to out/timeline.csv');return 0
if __name__=="__main__":sys.exit(main())
