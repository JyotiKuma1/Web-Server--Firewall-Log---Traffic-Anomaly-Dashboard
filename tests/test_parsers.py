"""Unit tests for CLF web log and firewall CSV parsers and quarantine writer."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from src.etl.parsers import (
    FormatDetectionError,
    QuarantineReason,
    QuarantineWriter,
    classify_user_agent,
    detect_format,
    parse_clf_line,
    parse_clf_timestamp,
    parse_firewall_lines,
    parse_web_lines,
)

# 25+ diverse valid CLF edge cases (IPv6, escaped quotes, '-' placeholders, offsets, query strings)
CLF_EDGE_CASES: list[tuple[str, dict[str, object]]] = [
    (
        '192.0.2.1 - - [10/Oct/2025:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326 '
        '"http://www.example.com/start.html" "Mozilla/4.08 [en] (Win98; I ;Nav)"',
        {"ip_address": "192.0.2.1", "status_code": 200, "bytes_sent": 2326},
    ),
    (
        '192.0.2.2 - frank [10/Oct/2025:13:55:36 +0530] "POST /login HTTP/1.1" 302 - "-" "curl/8"',
        {"remote_user": "frank", "status_code": 302, "bytes_sent": 0},
    ),
    (
        '2001:db8::1 - - [01/Jan/2026:00:00:00 +0000] "GET /api/v1/items?a=1&b=2 HTTP/2.0" '
        '200 100 "-" "Mozilla/5.0"',
        {"ip_address": "2001:db8::1", "protocol": "HTTP/2.0"},
    ),
    (
        '::1 ident1 user1 [15/Feb/2026:23:59:59 +0000] "HEAD /health HTTP/1.1" 204 - "-" "-"',
        {"ip_address": "::1", "method": "HEAD", "status_code": 204, "bytes_sent": 0},
    ),
    (
        '198.51.100.5 - - [02/Nov/2025:01:30:00 -0400] "PUT /api/v1/item/42 HTTP/1.1" 201 0 '
        '"https://app.example.com/edit" "python-requests/2.32"',
        {"method": "PUT", "status_code": 201, "bytes_sent": 0},
    ),
    (
        '198.51.100.6 - - [09/Mar/2025:02:30:00 -0500] "DELETE /api/v1/item/42 HTTP/1.1" 200 12 '
        '"-" "Go-http-client/2.0"',
        {"method": "DELETE"},
    ),
    (
        '198.51.100.7 - - [20/Mar/2026:10:00:00 +0000] "PATCH /api/v1/user HTTP/1.1" 400 80 '
        '"-" "Agent \\"Quoted\\" 1.0"',
        {"method": "PATCH", "user_agent": 'Agent "Quoted" 1.0'},
    ),
    (
        '198.51.100.8 - - [20/Mar/2026:10:00:00 +0000] "OPTIONS * HTTP/1.1" 204 - '
        '"https://example.com/?q=\\"test\\"" "Mozilla/5.0"',
        {"method": "OPTIONS", "referer": 'https://example.com/?q="test"'},
    ),
    (
        '198.51.100.9 - - [20/Mar/2026:10:00:00 +0000] "TRACE / HTTP/1.1" 405 150 "-" "curl"',
        {"method": "TRACE", "status_code": 405},
    ),
    (
        '198.51.100.10 - - [20/Mar/2026:10:00:00 +0000] "CONNECT example.com:443 HTTP/1.1" '
        '200 0 "-" "proxy"',
        {"method": "CONNECT"},
    ),
    (
        '198.51.100.11 - - [20/Mar/2026:10:00:00 +0000] "GET /" 200 10 "-" "-"',
        {"protocol": "HTTP/0.9"},
    ),
    (
        '10.0.0.1 - alice [29/Feb/2024:12:00:00 +0000] "GET /leap HTTP/1.1" 200 42 "-" "UA"',
        {"remote_user": "alice", "raw_endpoint": "/leap"},
    ),
    (
        '10.0.0.2 - - [31/Dec/2025:23:59:59 -0200] "GET /nye HTTP/1.1" 304 - "-" "UA"',
        {"status_code": 304, "bytes_sent": 0},
    ),
    (
        '10.0.0.3 - - [01/Apr/2026:08:00:00 +0900] "GET /a/b/c?x=1%202 HTTP/1.1" 200 500 "-" "UA"',
        {"raw_endpoint": "/a/b/c?x=1%202"},
    ),
    (
        '10.0.0.4 - - [01/May/2026:08:00:00 +0000] "GET / HTTP/1.1" 101 0 "-" "WebSocket"',
        {"status_code": 101},
    ),
    (
        '10.0.0.5 - - [01/Jun/2026:08:00:00 +0000] "GET /err HTTP/1.1" 503 300 "-" "UA"',
        {"status_code": 503},
    ),
    (
        '10.0.0.6 - - [01/Jul/2026:08:00:00 +0000] "GET /nf HTTP/1.1" 404 128 "-" "Googlebot/2.1"',
        {"status_code": 404},
    ),
    (
        '10.0.0.7 - - [01/Aug/2026:08:00:00 +0000] "POST /api/login HTTP/1.1" 401 64 "-" "UA"',
        {"status_code": 401},
    ),
    (
        '10.0.0.8 - - [01/Sep/2026:08:00:00 +0000] "POST /api/login HTTP/1.1" 403 64 "-" "UA"',
        {"status_code": 403},
    ),
    (
        '10.0.0.9 - - [01/Oct/2026:08:00:00 +0000] "GET /p HTTP/1.1" 301 0 "-" "UA"',
        {"status_code": 301},
    ),
    (
        '10.0.0.10 - - [01/Nov/2026:08:00:00 +0000] "GET /p HTTP/1.1" 502 512 "-" "UA"',
        {"status_code": 502},
    ),
    (
        '10.0.0.11 - - [01/Dec/2026:08:00:00 +0000] "GET /p HTTP/1.1" 599 1 "-" "UA"',
        {"status_code": 599},
    ),
    (
        '10.0.0.12 - - [01/Dec/2026:08:00:00 +0000] "GET /p HTTP/1.1" 100 0 "-" "UA"',
        {"status_code": 100},
    ),
    (
        '172.16.0.1 user99 - [05/Oct/2026:12:00:00 +0000] "GET /x HTTP/1.1" 200 1024 "" ""',
        {"ident": "user99", "referer": "", "user_agent": ""},
    ),
    (
        "2001:0db8:85a3:0000:0000:8a2e:0370:7334 - - [05/Oct/2026:12:00:00 +0000] "
        '"GET /v6 HTTP/1.1" 200 99 "-" "UA"',
        {"ip_address": "2001:0db8:85a3:0000:0000:8a2e:0370:7334"},
    ),
]


@pytest.mark.parametrize(("line", "expected"), CLF_EDGE_CASES)
def test_clf_edge_cases_parse_cleanly(line: str, expected: dict[str, object]) -> None:
    record, err = parse_clf_line(line, 1)
    assert err is None
    assert record is not None
    for key, val in expected.items():
        assert record[key] == val


def test_timestamp_offset_normalization() -> None:
    assert parse_clf_timestamp("10/Oct/2025:13:55:36 -0700") == datetime(
        2025, 10, 10, 20, 55, 36, tzinfo=UTC
    )
    assert parse_clf_timestamp("10/Oct/2025:13:55:36 +0530") == datetime(
        2025, 10, 10, 8, 25, 36, tzinfo=UTC
    )
    assert parse_clf_timestamp("10/Oct/2025:13:55:36 +0000") == datetime(
        2025, 10, 10, 13, 55, 36, tzinfo=UTC
    )


@pytest.mark.parametrize(
    ("bad_line", "expected_reason"),
    [
        ("totally invalid line", QuarantineReason.REGEX_NO_MATCH),
        (
            '999.999.1.1 - - [10/Oct/2025:13:55:36 +0000] "GET / HTTP/1.1" 200 10 "-" "UA"',
            QuarantineReason.BAD_IP,
        ),
        (
            '192.0.2.1 - - [99/Oct/2025:13:55:36 +0000] "GET / HTTP/1.1" 200 10 "-" "UA"',
            QuarantineReason.BAD_TIMESTAMP,
        ),
        (
            '192.0.2.1 - - [10/Oct/2025:13:55:36 +0000] "HACK / HTTP/1.1" 200 10 "-" "UA"',
            QuarantineReason.BAD_METHOD,
        ),
        (
            '192.0.2.1 - - [10/Oct/2025:13:55:36 +0000] "GET / HTTP/1.1" 999 10 "-" "UA"',
            QuarantineReason.BAD_STATUS,
        ),
        (
            '192.0.2.1 - - [10/Oct/2025:13:55:36 +0000] "GET / HTTP/1.1" 200 -5 "-" "UA"',
            QuarantineReason.BAD_BYTES,
        ),
        (
            '192.0.2.1 - - [10/Oct/2025:13:55:36 +0000] "GET / HTTP/1.1" 200 5 "-" "\ufffd"',
            QuarantineReason.ENCODING_ERROR,
        ),
        (
            '192.0.2.1 - - [10/Oct/2025:13:55:36 +0000] "GET /'
            + ("a" * 5000)
            + ' HTTP/1.1" 200 5 "-" "UA"',
            QuarantineReason.FIELD_TOO_LONG,
        ),
    ],
)
def test_invalid_web_lines_route_to_quarantine(
    tmp_path: Path,
    bad_line: str,
    expected_reason: QuarantineReason,
) -> None:
    with QuarantineWriter(tmp_path, "batch-1", "web") as writer:
        df, lines_read, quarantined = parse_web_lines([(1, bad_line)], quarantine_writer=writer)
    assert df.empty
    assert lines_read == 1
    assert quarantined == 1
    assert writer.output_path.exists()
    entry = json.loads(writer.output_path.read_text(encoding="utf-8").splitlines()[0])
    assert entry["reason_code"] == expected_reason.value
    assert entry["batch_id"] == "batch-1"
    assert entry["line_number"] == 1


def test_firewall_parser_validates_and_quarantines(tmp_path: Path) -> None:
    lines = [
        (1, "event_time,src_ip,dst_ip,dst_port,protocol,action,rule_id,bytes_transferred"),
        (2, "2026-10-01T12:00:00Z,198.51.100.1,10.0.0.1,443,TCP,ALLOW,R1,1024"),
        (3, "2026-10-01T12:01:00+02:00,198.51.100.2,10.0.0.1,22,TCP,DROP,R2,64"),
        (4, "2026-10-01T12:02:00Z,198.51.100.3,10.0.0.1,99999,TCP,DROP,R2,64"),
        (5, "2026-10-01T12:03:00Z,198.51.100.4,10.0.0.1,80,TCP,REJECT,R3,64"),
        (6, "bad,cols,only"),
        (7, "2026-10-01T12:04:00Z,not-an-ip,10.0.0.1,80,TCP,ALLOW,R1,64"),
        (8, "2026-10-01T12:05:00Z,198.51.100.5,10.0.0.1,80,TCP,ALLOW,R1,-10"),
    ]
    with QuarantineWriter(tmp_path, "batch-fw", "firewall") as writer:
        df, lines_read, quarantined = parse_firewall_lines(
            lines, quarantine_writer=writer, expect_header=True
        )

    assert lines_read == 7
    assert len(df) == 2
    assert quarantined == 5
    assert lines_read == len(df) + quarantined

    q_entries = [
        json.loads(line) for line in writer.output_path.read_text(encoding="utf-8").splitlines()
    ]
    assert [e["reason_code"] for e in q_entries] == [
        QuarantineReason.FW_BAD_PORT.value,
        QuarantineReason.FW_BAD_ACTION.value,
        QuarantineReason.FW_BAD_COLUMNS.value,
        QuarantineReason.BAD_IP.value,
        QuarantineReason.BAD_BYTES.value,
    ]


def test_user_agent_rule_ordering() -> None:
    assert classify_user_agent("") == "Script/CLI"
    assert classify_user_agent("-") == "Script/CLI"
    # Scanner masquerading with Mozilla/5.0 or Googlebot token must classify as Suspicious Scanner
    assert classify_user_agent("Mozilla/5.00 (Nikto/2.5.0) Googlebot-spoof") == "Suspicious Scanner"
    assert classify_user_agent("Mozilla/5.0 (compatible; Googlebot/2.1)") == "Known Bot"
    assert classify_user_agent("curl/8.7.1") == "Script/CLI"
    assert (
        classify_user_agent(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0 Safari/537.36"
        )
        == "Browser"
    )


def test_user_agent_100_labeled_fixture_accuracy() -> None:
    labeled: list[tuple[str, str]] = []
    # 25 Suspicious Scanners
    scanner_tools = [
        "sqlmap/1.8.10",
        "Mozilla/5.0 (Nikto/2.5.0)",
        "masscan/1.3",
        "Mozilla/5.0 Nmap Scripting Engine",
        "DirBuster-1.0-RC1",
        "gobuster/3.6",
        "ffuf/2.1.0",
        "WPScan v3.8.25",
        "Nuclei - Open-source project",
        "Nessus SOAP v1.0",
        "Acunetix Web Vulnerability Scanner",
        "BurpSuite Scanner",
        "zgrab/0.x",
        "THC-Hydra",
        "Medusa v2.2",
        "wfuzz/3.1",
        "feroxbuster/2.10.0",
        "Arachni/v1.6",
        "OpenVAS/22.4",
        "Havij 1.17",
        "Metasploit HTTP Client",
        "WhatWeb/0.5.5",
        "skipfish/2.10b",
        "w3af.org",
        "Mozilla/5.0 sqlmap/1.7",
    ]
    labeled.extend((ua, "Suspicious Scanner") for ua in scanner_tools)

    # 25 Known Bots
    bots = [
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        "Googlebot-Image/1.0",
        "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
        "DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)",
        "Baiduspider+(+http://www.baidu.com/search/spider.htm)",
        "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)",
        "Mozilla/5.0 (compatible; Yahoo! Slurp; http://help.yahoo.com/help/us/ysearch/slurp)",
        "Mozilla/5.0 (compatible; Applebot/0.1; +http://www.apple.com/go/applebot)",
        "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
        "Twitterbot/1.0",
        "LinkedInBot/1.0 (compatible; Mozilla/5.0)",
        "Mozilla/5.0 (compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)",
        "Pingdom.com_bot_version_1.4_(http://www.pingdom.com/)",
        "StatusCake_Pagespeed_Indy",
        "Datadog/Synthetics",
        "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
        "Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)",
        "Mozilla/5.0 (compatible; PetalBot;+https://webmaster.petalsearch.com/site/petalbot)",
        "Mozilla/5.0 (Linux; Android 5.0) Bytespider",
        "Mozilla/5.0 (compatible; MJ12bot/v1.4.8; http://mj12bot.com/)",
        "Mozilla/5.0 (compatible; DotBot/1.2; +https://opensiteexplorer.org/dotbot)",
        "Mozilla/5.0 AppleWebKit/537.36 (compatible; GPTBot/1.2)",
        "ClaudeBot/1.0 (+claudebot@anthropic.com)",
        "Mozilla/5.0 (compatible; Amazonbot/0.1)",
        "AdsBot-Google (+http://www.google.com/adsbot.html)",
    ]
    labeled.extend((ua, "Known Bot") for ua in bots)

    # 25 Script/CLI
    scripts = [
        "",
        "-",
        "   ",
        "curl/8.7.1",
        "curl/7.88.1",
        "Wget/1.21.4",
        "python-requests/2.32.3",
        "Python-urllib/3.12",
        "aiohttp/3.10.0",
        "python-httpx/0.27.2",
        "Go-http-client/2.0",
        "HTTPie/3.2.2",
        "axios/1.7.7",
        "node-fetch/3.3.2",
        "undici",
        "okhttp/4.12.0",
        "Java/21.0.2",
        "libwww-perl/6.77",
        "Ruby/3.3.0",
        "Mozilla/5.0 WindowsPowerShell/5.1.22621",
        "PostmanRuntime/7.42.0",
        "insomnia/9.3.3",
        "GuzzleHttp/7",
        "Faraday v2.9.0",
        "Scrapy/2.11.2 (+https://scrapy.org)",
    ]
    labeled.extend((ua, "Script/CLI") for ua in scripts)

    # 25 Browsers
    browsers = [
        f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/{120 + i}.0.0.0 Safari/537.36"
        for i in range(15)
    ] + [
        f"Mozilla/5.0 (X11; Linux x86_64; rv:{120 + i}.0) Gecko/20100101 Firefox/{120 + i}.0"
        for i in range(10)
    ]
    labeled.extend((ua, "Browser") for ua in browsers)

    assert len(labeled) == 100
    correct = sum(1 for ua, expected in labeled if classify_user_agent(ua) == expected)
    assert correct / len(labeled) >= 0.95


def test_detect_format_web_firewall_and_errors(tmp_path: Path) -> None:
    web_file = tmp_path / "web.log"
    web_file.write_text(
        '192.0.2.1 - - [01/Oct/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 100 "-" "Mozilla/5.0"\n',
        encoding="utf-8",
    )
    assert detect_format(web_file, "auto") == "web"
    assert detect_format(web_file, "firewall") == "firewall"

    fw_file = tmp_path / "fw.csv"
    fw_file.write_text(
        "event_time,src_ip,dst_ip,dst_port,protocol,action,rule_id,bytes_transferred\n"
        "2026-10-01T12:00:00Z,198.51.100.1,10.0.0.1,443,TCP,ALLOW,R1,512\n",
        encoding="utf-8",
    )
    assert detect_format(fw_file, "auto") == "firewall"

    mixed_file = tmp_path / "mixed.log"
    mixed_file.write_text(
        '192.0.2.1 - - [01/Oct/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 100 "-" "UA"\n'
        "2026-10-01T12:00:00Z,198.51.100.1,10.0.0.1,443,TCP,ALLOW,R1,512\n",
        encoding="utf-8",
    )
    with pytest.raises(FormatDetectionError, match="mixed"):
        detect_format(mixed_file, "auto")

    empty_file = tmp_path / "empty.log"
    empty_file.write_text("\n\n", encoding="utf-8")
    with pytest.raises(FormatDetectionError, match="no non-empty lines"):
        detect_format(empty_file, "auto")

    garbage_file = tmp_path / "garbage.log"
    garbage_file.write_text("not a valid web or firewall line\n", encoding="utf-8")
    with pytest.raises(FormatDetectionError, match="Unable to detect"):
        detect_format(garbage_file, "auto")
