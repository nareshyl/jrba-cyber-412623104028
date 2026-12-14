"""CVSS v3.1 scoring and SSH/nginx configuration audit."""
import csv,os,sys,re
import sec_utils
AV={"N":.85,"A":.62,"L":.55,"P":.2};AC={"L":.77,"H":.44};UI={"N":.85,"R":.62};CIA={"H":.56,"L":.22,"N":0}
REQ=("AV","AC","PR","UI","S","C","I","A")
def parse_vector(vector):
    if not vector.startswith("CVSS:3.1/"):raise ValueError("CVSS vector must start with CVSS:3.1/")
    vals={}
    for part in vector[len("CVSS:3.1/"):].split("/"):
        if ":" not in part:raise ValueError("Malformed metric")
        k,v=part.split(":",1);vals[k]=v
    if any(k not in vals for k in REQ):raise ValueError("Missing CVSS metric")
    if set(vals)!=set(REQ):raise ValueError("Unexpected CVSS metric")
    if vals["AV"] not in AV or vals["AC"] not in AC or vals["UI"] not in UI or vals["S"] not in ("U","C") or any(vals[k] not in CIA for k in "CIA"):raise ValueError("Invalid CVSS metric value")
    prvals={"N":.85,"L":.62,"H":.27} if vals["S"]=="U" else {"N":.85,"L":.68,"H":.5}
    if vals["PR"] not in prvals:raise ValueError("Invalid PR")
    return vals

def cvss31_base_score(vector):
    v=parse_vector(vector);iss=1-(1-CIA[v["C"]])*(1-CIA[v["I"]])*(1-CIA[v["A"]])
    impact=6.42*iss if v["S"]=="U" else 7.52*(iss-.029)-3.25*(iss-.02)**15
    if impact<=0:return 0.0
    exploit=8.22*AV[v["AV"]]*AC[v["AC"]]*( ({"N":.85,"L":.62,"H":.27} if v["S"]=="U" else {"N":.85,"L":.68,"H":.5})[v["PR"]])*UI[v["UI"]]
    return sec_utils.roundup(min(impact+exploit,10) if v["S"]=="U" else min(1.08*(impact+exploit),10))
def parse_sshd_config(text):
    out={}
    for line in text.splitlines():
        s=line.strip()
        if not s or s.startswith("#"):continue
        p=s.split(None,1)
        if len(p)==2:out.setdefault(p[0].lower(),p[1].strip())
    return out
def nginx_directives(text):
    out=[]
    for line in text.splitlines():
        s=line.split("#",1)[0].strip()
        if s.endswith(";"):
            p=s[:-1].strip().split(None,1)
            if p:out.append((p[0].lower(),p[1].strip() if len(p)>1 else ""))
    return out
SSH_CHECKS=[("SSH-1","permitrootlogin","prohibit-password","no","AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",lambda v:v not in ("no","prohibit-password")),("SSH-2","passwordauthentication","yes","no (keys only)","AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",lambda v:v!="no"),("SSH-3","maxauthtries","6","4 or less","AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",lambda v:int(v)>4),("SSH-4","permitemptypasswords","no","no","AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",lambda v:v!="no"),("SSH-5","x11forwarding","no","no","AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",lambda v:v!="no"),("SSH-6","allowusers",None,"AllowUsers with the named admin accounts","AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",lambda v:v is None)]
WEB_VECTORS={"WEB-1":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","WEB-2":"AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N","WEB-3":"AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N","WEB-4":"AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N","WEB-5":"AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"}
def _finding(id,asset,setting,found,recommended,vector):
    score=cvss31_base_score("CVSS:3.1/"+vector);return dict(id=id,asset=asset,setting=setting,found=found,recommended=recommended,vector="CVSS:3.1/"+vector,score=score,severity=sec_utils.cvss_severity(score))
def audit_sshd(text):
    c=parse_sshd_config(text);out=[]
    for id,key,default,reco,vec,bad in SSH_CHECKS:
        val=c.get(key,default)
        if bad(val):out.append(_finding(id,"sshd",key,val if val is not None else "(not set)",reco,vec))
    return out
def audit_nginx(text):
    d=nginx_directives(text);out=[]
    auto=[v for n,v in d if n=="autoindex"]
    if any(v.lower()=="on" for v in auto):out.append(_finding("WEB-1","nginx","autoindex",next(v for v in auto if v.lower()=="on"),"off (never list folders)",WEB_VECTORS["WEB-1"]))
    st=[v for n,v in d if n=="server_tokens"]
    if not st or st[0].lower()!="off":out.append(_finding("WEB-2","nginx","server_tokens",st[0] if st else "(not set = on)","off",WEB_VECTORS["WEB-2"]))
    if not any(n=="limit_req" for n,v in d):out.append(_finding("WEB-3","nginx","limit_req","(not set)","limit_req on /api/login",WEB_VECTORS["WEB-3"]))
    tls=[v for n,v in d if n=="ssl_protocols"]
    if any(re.search(r'\bTLSv1(?:\.1)?\b',v) for v in tls):out.append(_finding("WEB-4","nginx","ssl_protocols",next(v for v in tls if re.search(r'\bTLSv1(?:\.1)?\b',v)),"TLSv1.2 TLSv1.3",WEB_VECTORS["WEB-4"]))
    hsts=[v for n,v in d if n=="add_header" and v.lower().startswith("strict-transport-security")]
    if not hsts:out.append(_finding("WEB-5","nginx","add_header Strict-Transport-Security","(not set)","max-age=31536000",WEB_VECTORS["WEB-5"]))
    return out
APP=[("APP-1","/search?q= (shop web app)","always – seen in the logs: <script> is sent back in the page (200)","encode output; add a Content-Security-Policy","AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),("APP-2","/product?id= (shop web app)","always – seen in the logs: SQL text in id gives HTTP 500","parameterised SQL queries; validate id as a number","AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")]
def risk_register(sshd_text,nginx_text):
    rows=audit_sshd(sshd_text)+audit_nginx(nginx_text)
    for id,setting,found,reco,vec in APP:rows.append(_finding(id,"shop web app",setting,found,reco,vec))
    return sorted(rows,key=lambda x:(-x["score"],x["id"]))
def write_register(rows,path="out/risk_register.csv"):
    os.makedirs(os.path.dirname(path) or ".",exist_ok=True);fields=["id","asset","setting","found","recommended","vector","score","severity"]
    with open(path,"w",newline="",encoding="utf-8") as f:w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(rows)
    return path
def main(argv=None):
    with open("config/sshd_config",encoding="utf-8") as f:ssh=f.read()
    with open("config/nginx.conf",encoding="utf-8") as f:ng=f.read()
    rows=risk_register(ssh,ng);counts={x:sum(r["severity"]==x for r in rows) for x in ("Critical","High","Medium","Low")}
    print(f'Findings: {len(rows)} (Critical {counts["Critical"]}, High {counts["High"]}, Medium {counts["Medium"]}, Low {counts["Low"]})')
    for r in rows[:3]:print(f'{r["id"]} {r["setting"]} = {r["found"]}: {r["recommended"]}: {r["score"]:.1f} {r["severity"]}')
    write_register(rows);return 0
if __name__=="__main__":sys.exit(main())
