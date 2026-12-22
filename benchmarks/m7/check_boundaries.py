"""Execute against the checked-out CLI at the repository root."""
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from cli_runner import build

command = build(SimpleNamespace(target="wasm", release=True))

def trace(body,src,dport=65535,expected_status=0):
    ipv6=":" in src
    result=subprocess.run([*command,"trace","-","--family","ipv6" if ipv6 else "ipv4",
         "--src",src,"--dst","2001:db8::20" if ipv6 else "198.51.100.1",
         "--proto","tcp","--sport","0","--dport",str(dport),"--format","json"],
         input=("*filter\n:INPUT DROP [0:0]\n"+body+"\nCOMMIT\n").encode(),capture_output=True,check=False)
    assert result.returncode==expected_status,(result.returncode,result.stderr)
    report=json.loads(result.stdout)
    assert report["parseDiagnostics"]==[]
    return report["diagnostics"], report["traces"][0]
for address,expected in [("::ffff:0:0","ACCEPT"),("::ffff:ffff:ffff","ACCEPT"),("::fffe:ffff:ffff","DROP"),
    ("::1:0:0:0","DROP"),("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff","DROP")]:
    diag,step=trace("-A INPUT -s ::ffff:0:0/96 -p 6 --dport 65535 -j ACCEPT",address)
    assert [d["code"] for d in diag]==["FW008"] and "IPv4-mapped" in diag[0]["message"]
    assert step["outcome"]["verdict"]==expected
    print(address,expected,"FW008")
diag,step=trace("-A INPUT -s ::ffff:c000:201 -s 2001:db8::/32 -j LOG","::ffff:c000:201",expected_status=3)
assert diag==[] and step["outcome"]["kind"]=="uncertainMatch"
print("Duplicate selector, no static finding, uncertainMatch")
diag,step=trace("""-A INPUT -p tcp --dport 443 -j DROP
-I INPUT 1 -s 192.0.2.0/24 -p tcp --dport 443 -j ACCEPT
-A INPUT -s 192.0.2.1 -p tcp --dport 443 -j DROP""","192.0.2.1",443)
assert any((d["code"],d["line"],d["relatedLine"])==("FW001",5,4) for d in diag)
assert step["outcome"]["verdict"]=="ACCEPT" and step["stopSpan"]["line"]==4
print("Rule 5 shadowed by rule 4, verdict ACCEPT line 4")

# Post-release changes. Keep them outside the byte-for-byte historical corpus.
for call in ("-j", "-g"):
    for selector, verdict in (("-o +", "ACCEPT"), ("! -o +", "DROP")):
        body = f":C -\n-A INPUT {call} C\n-A C {selector} -p tcp --dport 22 -j ACCEPT"
        diag, step = trace(body, "203.0.113.9", 22)
        assert step["outcome"]["verdict"] == verdict
        assert [(d["code"], d["line"]) for d in diag] == (
            [("FW007", 5)] if verdict == "ACCEPT" else []
        )

diag, step = trace("-A INPUT -s ::ffff:192.0.2.0/120 -j ACCEPT", "::ffff:192.0.2.1")
assert step["outcome"]["verdict"] == "ACCEPT"
assert any(d["code"] == "FW008" and "IPv4-mapped" in d["message"] for d in diag)

diag, step = trace("-A INPUT -s 0.0.0.0/2 -p tcp --dport 22 -j ACCEPT\n"
                   "-A INPUT -s 64.0.0.0/2 -m limit --limit 1/min -j ACCEPT",
                   "65.0.0.1", 22, expected_status=3)
assert step["outcome"]["kind"] == "uncertainMatch"
finding, = diag
assert (finding["code"], finding["line"], finding["relatedLine"]) == ("FW008", 3, 4)
assert "unknown effective destination port scope" in finding["message"]
assert "22/SSH" not in finding["message"]
print("PASS wildcard calls, dotted IPv6 and mixed port scope")
