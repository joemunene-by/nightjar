"""Compares the alerts a Nightjar server raised with the techniques a simulation script ran.

Only alerts whose process descends from the simulation script count toward a technique; alerts
from other activity on the machine during the run are listed separately as background.
"""
import collections, json, re, sys, urllib.request

script, url, token = sys.argv[1], sys.argv[2], sys.argv[3]
marker = script.rsplit("/", 1)[-1]


def get(path):
    req = urllib.request.Request(f"{url}{path}", headers={"Authorization": f"Bearer {token}"})
    return json.load(urllib.request.urlopen(req))


def from_sim(alert):
    tree = get(f"/api/v1/alerts/{alert['id']}").get("tree") or {}
    chain = tree.get("ancestors", []) + ([tree["root"]] if tree.get("root") else [])
    return any(marker in " ".join(p.get("args") or []) for p in chain)


expected = re.findall(r"^step ([a-z0-9-]+)", open(script).read(), re.M)
alerts = get("/api/v1/alerts?limit=2000")
sim, background = [], []
for a in alerts:
    (sim if from_sim(a) else background).append(a)
got = collections.Counter(a["rule"] for a in sim)

for rule in expected:
    n = got.get(rule, 0)
    print(f"{'PASS' if n == 1 else ('MISS' if n == 0 else f'DUPLICATE x{n}'):12} {rule}")
extra = [a for a in sim if a["rule"] not in expected]
for a in extra:
    print(f"{'UNEXPECTED':12} {a['rule']}: {a['summary'][:120]}")
for a in background:
    print(f"{'BACKGROUND':12} {a['rule']}: {a['summary'][:120]}")
passed = sum(1 for r in expected if got.get(r) == 1)
print(f"\n{passed}/{len(expected)} techniques detected exactly once, {len(extra)} unexpected, {len(background)} from other activity")
sys.exit(0 if passed == len(expected) and not extra else 1)
