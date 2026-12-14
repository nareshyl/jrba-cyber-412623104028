"""Offline email triage and IOC extraction for synthetic reported messages."""
import email.policy, glob, os, re, sys, csv
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
import sec_utils
TRUSTED="sembaruthi.example";BRAND="sembaruthi"
class Links(HTMLParser):
    def __init__(self):super().__init__();self.in_a=False;self.href=None;self.text=[];self.rows=[]
    def handle_starttag(self,t,attrs):
        if t.lower()=="a":self.in_a=True;self.href=dict(attrs).get("href");self.text=[]
    def handle_data(self,d):
        if self.in_a:self.text.append(d)
    def handle_endtag(self,t):
        if t.lower()=="a" and self.in_a:self.rows.append(("".join(self.text).strip(),self.href));self.in_a=False

def load_email(path):
    with open(path,"rb") as f:return BytesParser(policy=email.policy.default).parse(f)
def auth_results(msg):
    out={"spf":"none","dkim":"none","dmarc":"none"}
    for h in msg.get_all("Authentication-Results",[]):
        for k in out:
            m=re.search(r'\b'+k+r'=([\w-]+)',str(h),re.I)
            if m:out[k]=m.group(1).lower()
    return out
def _domain(header):
    addr=parseaddr(str(header or ""))[1];return addr.rsplit("@",1)[1].lower() if "@" in addr else None
def sender_domains(msg):return {k:_domain(msg.get(h)) for k,h in (("from","From"),("return_path","Return-Path"),("reply_to","Reply-To"))}
def body_texts(msg):
    parts=msg.walk() if msg.is_multipart() else [msg];out=[]
    for p in parts:
        if p.get_content_disposition()=="attachment":continue
        if p.get_content_type() in ("text/plain","text/html"):
            try:out.append((p.get_content_type(),p.get_content()))
            except Exception:out.append((p.get_content_type(),p.get_payload(decode=True).decode(p.get_content_charset() or "utf-8","replace")))
    return out
def extract_urls(msg):
    urls=set()
    for _,txt in body_texts(msg):urls.update(x.rstrip(".,)") for x in re.findall(r'https?://[^\s"\'<>]+',txt))
    return sorted(urls)
def link_mismatches(msg):
    out=[]
    for typ,txt in body_texts(msg):
        if typ=="text/html":
            p=Links();p.feed(txt)
            for text,href in p.rows:
                if text.lower().startswith("http") and href and sec_utils.url_domain(text)!=sec_utils.url_domain(href):out.append((text,href))
    return out
def attachments(msg):
    out=[]
    for p in msg.walk():
        name=p.get_filename()
        if name:
            data=p.get_payload(decode=True) or b"";out.append({"filename":name,"size":len(data),"sha256":sec_utils.sha256_hex(data)})
    return out
def originating_ip(msg):
    headers=msg.get_all("Received",[])
    if not headers:return None
    matches=re.findall(r'\[([0-9a-fA-F:.]+)\]',str(headers[-1]))
    return matches[-1] if matches else None
def is_lookalike(domain):
    if not domain:return False
    labels=domain.lower().strip(".").split(".");registered=".".join(labels[-2:]) if len(labels)>=2 else domain.lower()
    if registered==TRUSTED:return False
    return any(sec_utils.levenshtein(part,BRAND)<=2 for part in labels[-2].split("-")) if len(labels)>=2 else False
def score_email(msg):
    score=0;reasons=[];a=auth_results(msg);d=sender_domains(msg);urls=extract_urls(msg);bodies=body_texts(msg)
    def add(cond,pts,why):
        nonlocal score
        if cond:score+=pts;reasons.append(why)
    add(a["spf"]!="pass",2,"SPF did not pass");add(a["dkim"]!="pass",1,"DKIM did not pass");add(a["dmarc"]=="fail",2,"DMARC failed")
    add(bool(d["reply_to"] and d["reply_to"]!=d["from"]),2,"Reply-To differs from From");add(bool(d["return_path"] and d["return_path"]!=d["from"]),1,"Return-Path differs from From")
    add(is_lookalike(d["from"]),3,"From domain is a look-alike")
    add(bool(link_mismatches(msg)),3,"Visible link and destination domains differ")
    add(any(is_lookalike(sec_utils.url_domain(u)) for u in urls),2,"A link uses a look-alike domain")
    add(any(u.lower().startswith("http://") for u in urls),1,"A link uses unencrypted HTTP")
    badext=(".html",".htm",".exe",".js",".zip",".iso",".scr",".vbs")
    add(any(x["filename"].lower().endswith(badext) for x in attachments(msg)),2,"Potentially dangerous attachment type")
    subject=str(msg.get("Subject","")).lower();add(any(w in subject for w in ("urgent","suspend","overdue","immediately","verify","won","winner","prize","gift","today","confidential")),1,"Urgency or reward language in subject")
    body=" ".join(t.lower() for _,t in bodies);add(any(w in body for w in ("bank transfer","wire transfer","gift card","upi")),2,"Payment or gift-card language in body")
    return score,reasons
def verdict(score):return "phishing" if score>=6 else "suspicious" if score>=3 else "clean"
def analyse(path):
    m=load_email(path);score,reasons=score_email(m);return {"file":os.path.basename(path),"from":sender_domains(m)["from"],"subject":str(m.get("Subject","")),"auth":auth_results(m),"score":score,"verdict":verdict(score),"reasons":reasons}
def iocs(path):
    m=load_email(path);name=os.path.basename(path);rows=[];ip=originating_ip(m)
    if ip:rows.append(("ip",sec_utils.defang(ip),name))
    domains=set()
    for d in sender_domains(m).values():
        if d and ".".join(d.split(".")[-2:])!=TRUSTED:domains.add(d)
    urls=extract_urls(m)
    for u in urls:
        d=sec_utils.url_domain(u)
        if d and ".".join(d.split(".")[-2:])!=TRUSTED:domains.add(d)
    for d in sorted(domains):rows.append(("domain",sec_utils.defang(d),name))
    for u in urls:
        if ".".join(sec_utils.url_domain(u).split(".")[-2:])!=TRUSTED:rows.append(("url",sec_utils.defang(u),name))
    for a in attachments(m):rows.append(("sha256",a["sha256"],name))
    return rows
def write_iocs(rows,path="out/iocs.csv"):
    os.makedirs(os.path.dirname(path) or ".",exist_ok=True)
    with open(path,"w",newline="",encoding="utf-8") as f:w=csv.writer(f);w.writerow(["type","value","source"]);w.writerows(rows)
    return path
def main(argv=None):
    rows=[];all_iocs=[]
    for p in sorted(glob.glob("data/emails/*.eml")):
        x=analyse(p);print(f'{x["file"]}: score {x["score"]} -> {x["verdict"]} (spf={x["auth"]["spf"]} dkim={x["auth"]["dkim"]} dmarc={x["auth"]["dmarc"]})')
        if x["verdict"]=="phishing":all_iocs.extend(iocs(p))
    write_iocs(all_iocs);print(f"IOCs: {len(all_iocs)} saved to out/iocs.csv");return 0
if __name__=="__main__":sys.exit(main())
