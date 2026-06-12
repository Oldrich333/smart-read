# AX: TEST | SUM: smart_io behavior — read tiers, grep summarization, glob, secret redaction, trust boundary | SIG: v1
import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))
from smart_io import SmartIO

REPO = Path(__file__).parent.parent


@pytest.fixture
def ws(tmp_path):
    (tmp_path / "small.py").write_text("def hello():\n    return 1\n")
    big = "# AX: CORE | SUM: big module | SIG: v1\n"
    body = "".join(f"    v{j} = {j}\n" for j in range(10))
    for i in range(120):
        big += f"def fn_{i}(x):\n{body}    return x + {i}\n\n"
    (tmp_path / "big.py").write_text(big)
    (tmp_path / ".env").write_text("API_KEY=sk_live_abcdef1234567890\nDEBUG=true\n")
    (tmp_path / "config.py").write_text('STRIPE_SECRET = "sk_test_zyxwvut987654321"\nPORT = 8080\n')
    sub = tmp_path / "pkg"
    sub.mkdir()
    for i in range(40):
        (sub / f"mod_{i}.py").write_text(f"# AX: UTIL | SUM: module {i} | SIG: v1\nVALUE = {i}\nneedle = True\n")
    return tmp_path


def test_read_small_returns_full(ws):
    io = SmartIO(str(ws))
    assert io.read("small.py") == "def hello():\n    return 1\n"


def test_read_large_returns_outline(ws):
    io = SmartIO(str(ws))
    out = io.read("big.py")
    assert "Structure:" in out and "def fn_0 (L" in out
    assert len(out) < len((ws / "big.py").read_text()) / 5


def test_read_focus_extracts_one_function(ws):
    io = SmartIO(str(ws))
    out = io.read("big.py", focus="fn_42")
    assert "fn_42" in out and "fn_43" not in out.split("]")[1]


def test_read_lines_range(ws):
    io = SmartIO(str(ws))
    out = io.read("big.py", lines="2-4")
    assert out.startswith("[Lines 2-4")


def test_read_raw_returns_full(ws):
    io = SmartIO(str(ws))
    assert io.read("big.py", raw=True) == (ws / "big.py").read_text()


def test_env_values_redacted_key_names_kept(ws):
    io = SmartIO(str(ws))
    out = io.read(".env")
    assert "sk_live_abcdef1234567890" not in out
    assert "API_KEY" in out and "<redacted:" in out


def test_secret_named_key_redacted_in_normal_file(ws):
    io = SmartIO(str(ws))
    out = io.read("config.py")
    assert "sk_test_zyxwvut987654321" not in out
    assert "PORT = 8080" in out


def test_grep_few_matches_full_output(ws):
    io = SmartIO(str(ws))
    out = io.grep("hello")
    assert "small.py" in out and "def hello" in out


def test_grep_many_matches_summarized_with_ax(ws):
    io = SmartIO(str(ws))
    out = io.grep("needle|VALUE")
    assert "matches in" in out and "mod_0.py: 2" in out
    assert "[AX headers]" in out and "# AX: UTIL" in out


def test_grep_raw_overrides_summary(ws):
    io = SmartIO(str(ws))
    out = io.grep("needle", raw=True)
    assert out.count("needle = True") == 40


def test_grep_redacts_secret_lines(ws):
    io = SmartIO(str(ws))
    out = io.grep("STRIPE", raw=True)
    assert "sk_test_zyxwvut987654321" not in out


def test_glob_summary_and_raw(ws):
    io = SmartIO(str(ws))
    out = io.glob("**/*.py")
    assert "[43 files]" in out and "pkg/: 40" in out
    raw = io.glob("**/*.py", raw=True)
    assert raw.count(".py") == 43


def test_escape_outside_root_blocked(ws):
    io = SmartIO(str(ws))
    with pytest.raises(ValueError):
        io.read("../../../etc/passwd")
    with pytest.raises(ValueError):
        io.read("/etc/passwd")


def test_binary_file_refused(ws):
    (ws / "blob.bin").write_bytes(b"\x00\x01\x02data")
    io = SmartIO(str(ws))
    assert io.read("blob.bin").startswith("error: binary")


def test_alias_maps_to_secondary_root(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (real / "f.txt").write_text("hi")
    io = SmartIO(str(tmp_path / "main_missing_ok"), aliases=f"/container/app->{real}")
    assert io.read("/container/app/f.txt") == "hi"


def test_mcp_server_end_to_end(ws):
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "smart_read", "arguments": {"path": "small.py"}}},
    ]
    stdin = "\n".join(json.dumps(m) for m in msgs) + "\n"
    r = subprocess.run([sys.executable, str(REPO / "mcp_server.py"), str(ws)],
                       input=stdin, capture_output=True, text=True, timeout=30)
    lines = [json.loads(l) for l in r.stdout.strip().split("\n")]
    assert lines[0]["result"]["serverInfo"]["name"] == "smart-read"
    assert {t["name"] for t in lines[1]["result"]["tools"]} == {"smart_read", "smart_grep", "smart_glob"}
    assert "def hello" in lines[2]["result"]["content"][0]["text"]
