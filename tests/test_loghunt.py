import gzip
import json

import pytest

from loghunt import LoghuntError, config, demo, readers, report, rules
from loghunt.cli import main

DEFAULT = config.load()


def http(**changes):
    row = {
        "ts": 1.0, "id.orig_h": "10.0.0.5", "id.resp_h": "8.8.8.8", "id.resp_p": 80,
        "method": "GET", "host": "site.example", "uri": "/", "status_code": 200,
        "request_body_len": 0, "response_body_len": 10, "resp_mime_types": ["text/html"],
    }
    return readers._network_event(row | changes)


def dns(query="a.example", **changes):
    row = {
        "ts": 1.0, "id.orig_h": "10.0.0.5", "id.resp_h": "10.0.0.53", "id.resp_p": 53,
        "query": query, "rcode_name": "NOERROR",
    }
    return readers._network_event(row | changes)


def sysmon(number=1, **changes):
    return readers._sysmon_event({"EventID": number, "Computer": "PC1"} | changes)


def hits(settings=DEFAULT, **events):
    return [(f.rule.id, f.severity) for f in rules.run(readers.Logs(**events), settings)]


def test_demo_finds_exactly_what_was_planted(tmp_path):
    demo.write(tmp_path)
    logs = readers.read_paths([tmp_path / f"{n}.jsonl" for n in ("http", "dns", "sysmon")])
    settings = config.load(tmp_path / "loghunt.toml")
    found = rules.run(logs, settings)
    assert {(f.rule.id, f.host) for f in found} == demo.PLANTED
    assert {f.rule.id for f in found} == {r.id for r in rules.RULES}
    top = rules.summarize_hosts(found, rules.host_addresses(logs, settings))[0]
    assert top.name == "FAB-PC07 (10.10.1.17)"
    assert top.sources == ["DNS", "HTTP", "Sysmon"]


def test_upload_direction_and_internal_targets():
    mb = 1024**2
    assert hits(http=[http(request_body_len=5 * mb)]) == [("HTTP-02", "중간")]
    assert not hits(http=[http(request_body_len=5 * mb, response_body_len=6 * mb)])
    assert not hits(http=[http(request_body_len=5 * mb, **{"id.resp_h": "10.0.0.9"})])
    assert not hits(http=[http(request_body_len=1000)])


def test_drive_by_needs_ip_host_and_referrer():
    base = {"uri": "/a/x.exe?v=1", "referrer": "http://news.example/"}
    assert hits(http=[http(host="8.8.8.8:8080", **base)]) == [("HTTP-03", "높음")]
    assert not hits(http=[http(host="site.example", **base)])
    assert not hits(http=[http(host="8.8.8.8", uri="/a/x.exe")])
    assert not hits(http=[http(host="8.8.8.8", status_code=404, **base)])


@pytest.mark.parametrize(
    ("uri", "expected"),
    [("/a.jpg?x=b.exe", [("HTTP-04", "높음")]), ("/get.php?id=1", [("HTTP-04", "중간")]),
     ("/setup.EXE", []), ("/download", [])],
)
def test_disguised_executable(uri, expected):
    assert hits(http=[http(uri=uri, resp_mime_types=["application/x-dosexec"])]) == expected


def test_method_threshold_is_exclusive():
    assert not hits(http=[http(method="OPTIONS")] * 10)
    assert hits(http=[http(method="OPTIONS")] * 11) == [("HTTP-01", "중간")]


@pytest.mark.parametrize(
    ("name", "expected"),
    [("a.b.example.com", ("a.b", "example.com")), ("www.site.co.kr", ("www", "site.co.kr")),
     ("site.co.kr", ("", "site.co.kr")), ("localhost", ("", "localhost")),
     ("x.co.", ("", "x.co"))],
)
def test_split_domain(name, expected):
    assert rules.split_domain(name) == expected


def test_long_subdomain_allowlist_matches_whole_labels():
    long = "a" * 30
    assert not hits(dns=[dns(f"{long}.amazonaws.com")])
    assert hits(dns=[dns(f"{long}.evilamazonaws.com")]) == [("DNS-01", "낮음")]
    assert hits(dns=[dns(f"{long}{n}.t.example") for n in range(20)]) == [("DNS-01", "높음")]


def test_unauthorized_dns(tmp_path):
    path = tmp_path / "c.toml"
    path.write_text('[network]\ndns_servers = ["10.0.0.53"]\n', encoding="utf-8")
    settings = config.load(path)
    assert hits(settings, dns=[dns(**{"id.resp_h": "1.1.1.1"})]) == [("DNS-02", "중간")]
    assert not hits(settings, dns=[dns()])
    assert not hits(settings, dns=[dns(**{"id.orig_h": "10.0.0.53", "id.resp_h": "1.1.1.1"})])
    assert not hits(settings, dns=[dns(**{"id.resp_h": "224.0.0.251", "id.resp_p": 5353})])
    assert not hits(dns=[dns(**{"id.resp_h": "1.1.1.1"})])


def test_nxdomain_counts_distinct_names():
    assert not hits(dns=[dns("same.example", rcode_name="NXDOMAIN")] * 100)
    many = [dns(f"n{n}.example", rcode_name="NXDomain") for n in range(20)]
    assert hits(dns=many) == [("DNS-03", "높음")]


@pytest.mark.parametrize(
    ("image", "expected"),
    [(r"C:\Windows\System32\svchost.exe", []),
     (r"C:\Program Files\App\a.exe", []),
     (r"C:\Windows\Temp\a.exe", ["높음"]),
     (r"C:\data\system32\a.exe", ["낮음"]),
     (r"C:\WindowsFake\a.exe", ["낮음"]),
     (r"C:\$Recycle.Bin\S-1\a.exe", ["높음"]),
     (r"C:\Users\kim\Downloads\a.exe", ["중간"])],
)
def test_unusual_folder(image, expected):
    assert hits(sysmon=[sysmon(Image=image)]) == [("END-01", s) for s in expected]


def test_self_delete_requires_own_file():
    base = {"Image": r"C:\Windows\System32\cmd.exe", "ParentImage": r"C:\Program Files\A\a.exe"}
    assert hits(sysmon=[sysmon(CommandLine="cmd /c del a.exe", **base)]) == [("END-02", "높음")]
    assert not hits(sysmon=[sysmon(CommandLine="cmd /c del old.log", **base)])
    assert not hits(sysmon=[sysmon(CommandLine="cmd /c model a.exe", **base)])


def test_connection_burst():
    image = r"D:\tool\t.exe"

    def connect(count, target):
        return [sysmon(3, Image=image, DestinationIp=target(n)) for n in range(count)]

    assert not hits(sysmon=connect(50, lambda n: "8.8.8.8"))
    assert hits(sysmon=connect(51, lambda n: "8.8.8.8")) == [("END-03", "높음")]
    assert hits(sysmon=connect(21, lambda n: f"8.8.8.{n}")) == [("END-03", "높음")]
    assert not hits(sysmon=connect(60, lambda n: "192.168.0.9"))


def test_netsh_severity():
    image = r"C:\Windows\System32\netsh.exe"
    show = sysmon(Image=image, CommandLine="netsh interface show interface")
    proxy = sysmon(Image=image, CommandLine="netsh interface portproxy add v4tov4 listenport=80")
    assert hits(sysmon=[show]) == [("END-04", "낮음")]
    assert hits(sysmon=[proxy]) == [("END-04", "높음")]


ZEEK = (
    "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tdns\n"
    "#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\tquery\trcode_name\n"
    "#types\ttime\taddr\taddr\tport\tstring\tstring\n"
    "1700000000.5\t10.0.0.5\t10.0.0.53\t53\ta\\x09b.example\tNXDOMAIN\n"
    "broken line\n"
    "1700000001.5\t10.0.0.5\t10.0.0.53\t53\t-\t-\n#close\t2025\n"
)


def test_zeek_tsv_and_gzip(tmp_path):
    path = tmp_path / "dns.log.gz"
    path.write_bytes(gzip.compress(ZEEK.encode()))
    logs = readers.read_paths([tmp_path])
    assert [e["query"] for e in logs.dns] == ["a\tb.example", ""]
    assert logs.dns[0]["time"].year == 2023
    assert logs.skipped_lines == 1


XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
<Provider Name="{provider}"/><EventID>1</EventID><Computer>PC1</Computer></System><EventData>
<Data Name="UtcTime">2025-01-02 03:04:05.678</Data><Data Name="Image">C:\\Temp\\한글.exe</Data>
</EventData></Event>"""


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16", "cp949"])
def test_sysmon_xml(tmp_path, encoding):
    path = tmp_path / "s.xml"
    events = XML.format(provider="Microsoft-Windows-Sysmon") + XML.format(provider="Kernel-General")
    path.write_text(events, encoding=encoding)
    logs = readers.read_paths([path])
    assert len(logs.sysmon) == 1
    assert logs.sysmon[0]["Image"] == "C:\\Temp\\한글.exe"
    assert logs.sysmon[0]["time"].hour == 3
    path.write_text(f'<?xml version="1.0"?><Events>{events}</Events>', encoding=encoding)
    assert len(readers.read_paths([path]).sysmon) == 1


def test_bad_inputs(tmp_path):
    path = tmp_path / "x.xml"
    path.write_text('<!DOCTYPE x [<!ENTITY a "b">]><Event/>', encoding="utf-8")
    with pytest.raises(LoghuntError, match="DOCTYPE"):
        readers.read_paths([path])
    path.write_text("hello", encoding="utf-8")
    with pytest.raises(LoghuntError, match="인식"):
        readers.read_paths([path])
    with pytest.raises(LoghuntError, match="찾을 수"):
        readers.read_paths([tmp_path / "none.log"])


@pytest.mark.parametrize(
    "text",
    ["[network]\ndns_server = []", "[thresholds]\na = 1", '[threshold]\nupload_mb = "1"',
     '[network]\ndns_servers = ["abc"]', "[network"],
)
def test_config_mistakes_are_reported(tmp_path, text):
    path = tmp_path / "c.toml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(LoghuntError):
        config.load(path)


def test_report_escapes_log_content():
    attack = "<script>alert(1)</script>"
    event = http(uri=f"/{attack}/a.jpg", resp_mime_types=["application/x-dosexec"])
    logs = readers.Logs(http=[event])
    findings = rules.run(logs, DEFAULT)
    html = report.to_html(findings, rules.summarize_hosts(findings, {}), logs)
    assert "<script" not in html and "&lt;script&gt;" in html


def test_terminal_control_characters_are_removed(tmp_path, capsys):
    row = {"EventID": 1, "Computer": "PC\x1b[2J", "Image": "C:\\Temp\\a\x1b]0;x\x07.exe"}
    path = tmp_path / "s.json"
    path.write_text(json.dumps(row), encoding="utf-8")
    assert main(["scan", str(path), "-o", str(tmp_path / "out")]) == 0
    assert "\x1b" not in capsys.readouterr().out


def test_cli(tmp_path, capsys):
    assert main(["demo", "-o", str(tmp_path / "r")]) == 0
    assert "먼저 볼 호스트: FAB-PC07" in capsys.readouterr().out
    assert json.loads((tmp_path / "r/findings.json").read_text("utf-8"))["skipped_lines"] == 0
    target = tmp_path / "c.toml"
    assert main(["init-config", str(target)]) == 0
    assert main(["init-config", str(target)]) == 1
    assert config.load(target) == DEFAULT
    assert main(["scan", str(tmp_path / "none")]) == 1
