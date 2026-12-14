"""Detection rules and ground-truth evaluation for the synthetic pharmacy logs."""
import csv, os, sys
from collections import defaultdict
from urllib.parse import unquote
import triage
RULES={"SSH_BRUTE_FORCE":("T1110.001","high"),"SSH_PASSWORD_SPRAY":("T1110.003","medium"),"LOGIN_AFTER_BRUTE_FORCE":("T1078","critical"),"NEW_LOCAL_ACCOUNT":("T1136.001","high"),"WEB_CREDENTIAL_STUFFING":("T1110.004","high"),"WEB_ATTACK_PATTERN":("T1190","high")}
WEB_PATTERNS=["../","/etc/passwd","' or '1'='1","union select","<script","/.env","/.git/","/wp-admin","/wp-login","/backup/"]
def max_in_window(times,minutes):
    a=sorted(times);left=best=0
    from datetime import timedelta
    for right,t in enumerate(a):
        while t-a[left]>timedelta(minutes=minutes):left+=1
        best=max(best,right-left+1)
    return best

def _alert(rule,ip,user,items,count=None):
    tech,sev=RULES[rule];ts=[x["ts"] for x in items]
    return dict(rule=rule,technique=tech,severity=sev,ip=ip,user=user,first=min(ts),last=max(ts),count=len(items) if count is None else count)
def detect_bruteforce(events,threshold=10,minutes=5):
    g=defaultdict(list)
    for e in events:
        if e["event"]=="failed" and e.get("ip"):g[e["ip"]].append(e)
    return [_alert("SSH_BRUTE_FORCE",ip,None,items) for ip,items in sorted(g.items()) if max_in_window([x["ts"] for x in items],minutes)>=threshold]
def detect_password_spray(events,min_users=10,minutes=60):
    g=defaultdict(list)
    for e in events:
        if e["event"]=="failed" and e.get("ip"):g[e["ip"]].append(e)
    out=[]
    from datetime import timedelta
    for ip,items in sorted(g.items()):
        items=sorted(items,key=lambda x:x["ts"]);found=False
        for i,start in enumerate(items):
            win=[x for x in items[i:] if x["ts"]-start["ts"]<=timedelta(minutes=minutes)]
            if len({x["user"] for x in win if x.get("user")})>=min_users:
                out.append(_alert("SSH_PASSWORD_SPRAY",ip,None,items,len({x["user"] for x in items if x.get("user")})));found=True;break
    return out
def detect_login_after_bruteforce(events,min_failures=5):
    return [_alert("LOGIN_AFTER_BRUTE_FORCE",x["ip"],x["user"],[{"ts":x["ts"]}],x["failures_before"]) for x in triage.compromised_logins(events,min_failures)]
def detect_new_account(events):
    return [_alert("NEW_LOCAL_ACCOUNT",None,e["user"],[e],1) for e in events if e["event"]=="new_user"]
def detect_credential_stuffing(requests,threshold=10,minutes=10):
    g=defaultdict(list)
    for r in requests:
        if r["method"]=="POST" and r["path"].split("?")[0]=="/api/login" and r["status"]==401:g[r["ip"]].append(r)
    return [_alert("WEB_CREDENTIAL_STUFFING",ip,None,items) for ip,items in sorted(g.items()) if max_in_window([x["ts"] for x in items],minutes)>=threshold]
def stuffing_successes(requests,ips):
    return sorted([(r["ts"],r["ip"]) for r in requests if r["ip"] in ips and r["method"]=="POST" and r["path"].split("?")[0]=="/api/login" and r["status"]==200])
def is_attack_path(path):
    p=unquote(path).lower();return any(x in p for x in WEB_PATTERNS)
def detect_web_attacks(requests):
    g=defaultdict(list)
    for r in requests:
        if is_attack_path(r["path"]):g[r["ip"]].append(r)
    return [_alert("WEB_ATTACK_PATTERN",ip,None,items) for ip,items in sorted(g.items())]
def run_all(auth_events,web_requests):
    all_alerts=detect_bruteforce(auth_events)+detect_password_spray(auth_events)+detect_login_after_bruteforce(auth_events)+detect_new_account(auth_events)+detect_credential_stuffing(web_requests)+detect_web_attacks(web_requests)
    return sorted(all_alerts,key=lambda x:(x["first"],x["rule"]))
def load_truth(path="data/ground_truth.csv"):
    out=defaultdict(set)
    with open(path,newline="",encoding="utf-8") as f:
        for r in csv.DictReader(f):out[r["activity"]].add(r["ip"])
    return dict(out)
def evaluate(alert_ips,truth_ips):
    a=set(alert_ips);t=set(truth_ips);tp=len(a&t);fp=len(a-t);fn=len(t-a)
    return dict(tp=tp,fp=fp,fn=fn,precision=round(tp/(tp+fp),2) if tp+fp else 0.0,recall=round(tp/(tp+fn),2) if tp+fn else 0.0)
def threshold_table(events,truth_ips,thresholds=(3,5,10,20)):
    return [{"threshold":t,**evaluate([x["ip"] for x in detect_bruteforce(events,t)],truth_ips)} for t in thresholds]
def write_alerts(alerts,path="out/alerts.csv"):
    os.makedirs(os.path.dirname(path) or ".",exist_ok=True);fields=["first","last","rule","technique","severity","ip","user","count"]
    with open(path,"w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader()
        for a in alerts:w.writerow({**a,"first":a["first"].strftime("%Y-%m-%d %H:%M:%S"),"last":a["last"].strftime("%Y-%m-%d %H:%M:%S"),"count":a["count"] if a["count"] is not None else "-"})
    return path
def main(argv=None):
    auth=triage.load_auth();web=triage.load_access();alerts=run_all(auth,web);print(f"Alerts: {len(alerts)}")
    for rule,(tech,_) in RULES.items():
        rows=[a for a in alerts if a["rule"]==rule];names=[a["user"] if a["user"] else a["ip"] for a in rows]
        suffix=" - "+", ".join(str(x) for x in names) if len(rows) in (1,2) else ""
        print(f"  {rule} ({tech}): {len(rows)}{suffix}")
    truth=load_truth().get("brute_force",set());print("Brute-force threshold (5 min): TP FP FN precision recall")
    for x in threshold_table(auth,truth):print(f'  {x["threshold"]:>2}: {x["tp"]} {x["fp"]} {x["fn"]} {x["precision"]:.2f} {x["recall"]:.2f}')
    stuff=detect_credential_stuffing(web);ips={a["ip"] for a in stuff};success=stuffing_successes(web,ips);ev=evaluate(ips,load_truth().get("credential_stuffing",ips))
    print(f'Credential stuffing: {len(ips)} IPs (precision {ev["precision"]:.2f}, recall {ev["recall"]:.2f}), {len(success)} logins succeeded: '+", ".join(sorted({ip for _,ip in success})))
    write_alerts(alerts);print("Saved out/alerts.csv");return 0
if __name__=="__main__":sys.exit(main())
