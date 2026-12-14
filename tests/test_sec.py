import pytest
import detections
import phishing
import sec_utils
import triage
import vulnreview

@pytest.fixture(scope="module")
def auth():
    return triage.load_auth()

def test_auth_log_has_failed_logins(auth):
    assert sum(e["event"] == "failed" for e in auth) == 162

def test_defang_every_dot():
    assert sec_utils.defang("http://a.b.example/x") == "hxxp://a[.]b[.]example/x"

def test_cvss_known_vector():
    assert vulnreview.cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8

def test_lookalike_domain():
    assert phishing.is_lookalike("sembaruthl.example") is True

# ---- Additional tests ----
def test_syslog_single_digit_day():
    from datetime import datetime
    assert sec_utils.parse_syslog_ts("Nov  8 02:10:03",2026)==datetime(2026,11,8,2,10,3)
def test_private_ip_ranges():
    assert sec_utils.is_private_ip("172.31.5.1") and not sec_utils.is_private_ip("100.64.0.1")
def test_entropy_bits():
    assert sec_utils.shannon_entropy("ab")==1.0 and sec_utils.shannon_entropy("abcd")==2.0
def test_roundup_and_severity():
    assert [sec_utils.roundup(x) for x in (4.02,4.0,7.51)]==[4.1,4.0,7.6]
    assert sec_utils.cvss_severity(8.9)=="High" and sec_utils.cvss_severity(9.0)=="Critical"
def test_parse_vector_rejects_missing():
    with pytest.raises(ValueError):vulnreview.parse_vector("CVSS:3.1/AV:N/AC:L")
def test_auth_summary(auth):
    assert triage.auth_summary(auth)["failed"]==162
def test_access_summary():
    s=triage.web_summary(triage.load_access());assert s["requests"]==6294 and s["server_errors"]==14
def test_compromised_login(auth):
    x=triage.compromised_logins(auth);assert [(a["user"],a["ip"]) for a in x]==[("backup","203.0.113.45"),("support","203.0.113.45")]
def test_bruteforce(auth):
    assert {x["ip"] for x in detections.detect_bruteforce(auth)}=={"198.51.100.9","203.0.113.45"}
def test_evaluate():
    assert detections.evaluate(["a","b"],["b","c"])=={"tp":1,"fp":1,"fn":1,"precision":0.5,"recall":0.5}
def test_email_verdicts():
    assert [phishing.analyse(f"data/emails/mail{i}.eml")["verdict"] for i in range(1,5)]==["phishing","clean","suspicious","phishing"]
def test_cvss_web1():
    assert vulnreview.cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")==7.5
def test_write_timeline_tmp_path(auth,tmp_path):
    p=tmp_path/"nested"/"timeline.csv";triage.write_timeline([],str(p));assert p.exists()
def test_triage_main_output(capsys):
    triage.main();assert "Auth events: 231" in capsys.readouterr().out

def test_parse_syslog_padded_day_regression():
    from datetime import datetime
    assert sec_utils.parse_syslog_ts("Nov  8 02:10:03",2026)==datetime(2026,11,8,2,10,3)
def test_private_ip_regression():
    assert not sec_utils.is_private_ip("100.64.0.1") and sec_utils.is_private_ip("172.31.5.1")
def test_defang_all_dots_regression():
    assert sec_utils.defang("http://a.b.example/x")=="hxxp://a[.]b[.]example/x"
def test_entropy_log2_regression():
    assert sec_utils.shannon_entropy("ab")==1.0 and sec_utils.shannon_entropy("abcd")==2.0
def test_roundup_regression():
    assert (sec_utils.roundup(4.02),sec_utils.roundup(4.0),sec_utils.roundup(7.51))==(4.1,4.0,7.6)
def test_cvss_severity_regression():
    assert sec_utils.cvss_severity(8.9)=="High" and sec_utils.cvss_severity(9.0)=="Critical"
