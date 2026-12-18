"""Run with python3 tools/generate-architecture-evolution.py to rebuild the offline story."""
import base64
import json
from pathlib import Path
import runpy

here = Path(__file__).resolve().parent
docs = here.parent / "docs"
source = runpy.run_path(str(here / "extract-progress-analysis.py"))
revision = source["git"]("rev-parse", "aeba9b3e").strip()
records, _ = source["committed_progress"](revision)
history = source["commits"](revision)
links = {c.sha[:8]: (r, c) for r, c in source["linked_records"](records, history) if c}
commit = next(c for c in history if c.sha.startswith("46e8316a"))
links["46e8316a"] = next(r for r in records if commit.subject in r.title), commit
# Editorial cumulative levels, relative to the end of this story.
story = [
    ("512337f4", "Native calls gain a fallback for object deletion", dict(native=15)),
    ("34464226", "The VM reports when no applet selection is pending", dict(runtime=12)),
    ("9bd89dfd", "The first Pico 2 smoke build gets a hardware test cycle", dict(sdk=55)),
    ("ab8e6212", "Heap diagnostics bring memory use into view", dict(sdk=75, vm=14)),
    ("dc76f431", "USB gains a smart card interface", dict(usb=38, host=22)),
    ("42130c97", "The card manager answers SELECT", dict(manager=18, runtime=25)),
    ("cdb5ec4c", "SCP03 adds a secure channel for card management", dict(manager=48, crypto=14)),
    ("f6e62470", "Registered applet objects enter persistent storage", dict(applets=18, persistence=24, flash=14)),
    ("e57745dc", "Byte array search moves into native code", dict(native=31)),
    ("00a8efd5", "The interpreter captures return values from the top frame", dict(vm=32)),
    ("7b4dbe6b", "Smaller filesystem snapshots save space on the Pico", dict(flash=38,persistence=37)),
    ("fbb0b720", "JCAlgTest probes SHA-256 on the board", dict(crypto=27,applets=30,host=36)),
    ("69c5d9ee", "Garbage collection tracks objects restored on demand", dict(vm=43,persistence=45)),
    ("89f87022", "Flash slots make room for multiple CAP packages", dict(store=42,flash=55)),
    ("9d0b1c6d", "JCAlgTest checks algorithm support on hardware", dict(applets=48,crypto=42,native=45)),
    ("3a940511", "Remote calls preserve Java Card exception reasons", dict(runtime=40,native=52)),
    ("84c439d2", "The symmetric crypto build heads to Windows testing", dict(host=51)),
    ("c9a813ab", "The virtual reader tests recovery after installation", dict(store=59,manager=61)),
    ("46709606", "RSA key components reach storage in batches", dict(crypto=53,persistence=56)),
    ("319c8144", "Recovery tests cover snapshots during object reclamation", dict(flash=69,persistence=65)),
    ("4f836bd9", "Native progress reporting runs on Pico 2", dict(native=63,sdk=88)),
    ("9302f15a", "Tests exercise progress reporting over CCID", dict(usb=61,host=63)),
    ("6004fccb", "Objects in the same package share heap handles", dict(vm=55,runtime=52)),
    ("b9bd36cd", "Each applet instance gets its own remote registry", dict(runtime=65,applets=60)),
    ("v0.1", "The first functional release", {}),
    ("1c2028bc", "Card identification passes hardware acceptance", dict(manager=76,host=72)),
    ("971887e4", "Hardware tools can target a Pico by USB port", dict(sdk=100)),
    ("bfe3780e", "Repeated tests check that heap space is reclaimed", dict(vm=67)),
    ("1651bbdd", "Object deletion gets bounded processing time on the board", dict(runtime=78,persistence=75)),
    ("a1639b68", "Smaller object handles leave more room for native code", dict(vm=78,native=76)),
    ("v0.2", "Stability and garbage collection improvements", {}),
    ("46e8316a", "ML-KEM and ML-DSA bring post-quantum cryptography", dict(crypto=72)),
    ("9148f29c", "USB stays responsive as CAP loading finishes", dict(usb=85,store=80,manager=87)),
    ("v0.3", "Java Card 3.2 preview and post-quantum support", {}),
    ("7b03030c", "The board rejects 31 malformed CAP images", dict(store=100,manager=100)),
    ("0feeeaa4", "Recovery tests simulate a flash journal read-back mismatch", dict(flash=87,persistence=88)),
    ("d674ae8d", "Sanitizers check USB frames and card commands", dict(usb=100)),
    ("5e7577ea", "Two boards validate ML-KEM and ML-DSA", dict(crypto=100,applets=85)),
    ("53da406a", "Windows completes the scoped max_crypto checks", dict(host=100,applets=100)),
    ("0ffcc320", "Post-quantum constructors move into native code", dict(native=90)),
    ("v0.4-rc1", "The fourth release reaches candidate testing", dict(flash=100,persistence=100)),
    ("aeba9b3e", "A remote call returns a full 32-bit integer on Pico 2", dict(vm=100,runtime=100,native=100)),
]
events = []
levels = {}
for ref, caption, fill in story:
    if ref.startswith("v"):
        sha = source["git"]("rev-parse", ref + "^{commit}").strip()
        day = source["git"]("tag", "-l", ref, "--format=%(creatordate:short)").strip()
        evidence = dict(tag=ref)
    else:
        record, commit = links[ref]
        day, sha = commit.day, commit.sha
        evidence = dict(line=record.line, title=record.title)
    assert not events or day >= events[-1]["day"], ref
    for key, value in fill.items():
        assert levels.get(key, 0) < value <= 100
    levels.update(fill)
    events.append(dict(day=day, commit=sha, caption=caption, fill=fill, **evidence))
assert len(levels) == 12 and set(levels.values()) == {100}
data = json.dumps(dict(revision=revision, events=events), indent=2, ensure_ascii=False)
png = base64.b64encode((docs / "pico_jcvm_firmware_architecture_flat.png").read_bytes()).decode()
template = (here / "architecture-evolution.html").read_text()
page = template.replace("@PNG@", png).replace("@DATA@", data.replace("<", r"\u003c"))
(docs / "architecture_evolution.json").write_text(data + "\n")
(docs / "architecture_evolution.html").write_text(page)
