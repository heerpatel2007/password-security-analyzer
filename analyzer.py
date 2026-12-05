"""Core password-security logic: scoring, patterns, reuse detection, generation."""
import csv, hashlib, io, math, re, secrets, string, urllib.request
from collections import defaultdict

COMMON = {"password", "123456", "12345678", "123456789", "qwerty", "abc123", "letmein",
          "admin", "welcome", "iloveyou", "monkey", "dragon", "football", "login",
          "princess", "sunshine", "master", "passw0rd", "shadow", "trustno1",
          "password1", "password123", "admin123", "qwerty123", "111111", "000000"}
KEYBOARD = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "0987654321", "abcdefghijklmnopqrstuvwxyz"]
LEET = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o", "$": "s", "5": "s", "7": "t"})
WORDS = """anchor bridge candle desert eagle forest garden harbor island jungle kettle lantern meadow
nectar orchard pepper quartz river saddle timber umbrella valley willow yellow zephyr acorn breeze copper
dolphin ember falcon glacier hollow indigo jasmine kernel lagoon marble nimbus oyster pebble quiver raven
summit tundra velvet walnut xenon yonder zenith cobalt thunder maple coral flint ginger harvest mosaic
orbit prism ripple spruce topaz violet whisper cinder""".split()
GUESSES_PER_SEC = 1e10  # offline attack against a fast hash (GPU rig)


def pool_size(pw):
    pools = [(r"[a-z]", 26), (r"[A-Z]", 26), (r"\d", 10), (r"[^A-Za-z0-9]", 33)]
    return sum(n for rx, n in pools if re.search(rx, pw)) or 1


def entropy_bits(pw):
    return len(pw) * math.log2(pool_size(pw))


def humanize(seconds):
    if seconds < 1: return "instantly"
    steps = [("second", 60), ("minute", 60), ("hour", 24), ("day", 365), ("year", 100), ("century", 1e9)]
    v = seconds
    for name, div in steps:
        if v < div: return f"{v:.0f} {name}{'' if round(v) == 1 else 's'}"
        v /= div
    return "millions of years"


def find_patterns(pw):
    """Return list of (issue, penalty_in_bits)."""
    low, issues = pw.lower(), []
    norm = low.translate(LEET)
    if low in COMMON or norm in COMMON:
        issues.append(("Matches a very common password", 60))
    elif any(c in norm for c in COMMON if len(c) >= 5):
        issues.append(("Contains a common password", 45))
    if re.search(r"(.)\1{2,}", pw):
        issues.append(("Repeated characters (e.g. aaa)", 8))
    for row in KEYBOARD:
        for i in range(len(row) - 3):
            if row[i:i + 4] in low or row[i:i + 4][::-1] in low:
                issues.append(("Keyboard or alphabet sequence", 12)); break
        else: continue
        break
    if re.search(r"(19|20)\d{2}", pw):
        issues.append(("Contains a year", 14))
    if re.fullmatch(r"[A-Za-z]+\d{1,4}[^A-Za-z0-9]?", pw):
        issues.append(("Word + number pattern", 22))
    if pw.isalpha() or pw.isdigit():
        issues.append(("Uses only one character type", 10))
    if len(pw) < 8:
        issues.append(("Shorter than 8 characters", 15))
    return issues


def analyze(pw):
    if not pw:
        return {"score": 0, "label": "Empty", "entropy": 0, "crack_time": "-", "issues": [], "checks": {}, "suggestions": []}
    issues = find_patterns(pw)
    bits = max(0, entropy_bits(pw) - sum(p for _, p in issues))
    score = min(100, round(bits / 80 * 100))
    label = ("Very weak", "Weak", "Fair", "Strong", "Excellent")[min(4, score // 20)]
    seconds = (2 ** bits) / 2 / GUESSES_PER_SEC
    checks = {"12+ characters": len(pw) >= 12, "Lowercase": bool(re.search(r"[a-z]", pw)),
              "Uppercase": bool(re.search(r"[A-Z]", pw)), "Numbers": bool(re.search(r"\d", pw)),
              "Symbols": bool(re.search(r"[^A-Za-z0-9]", pw)), "No common patterns": not issues}
    tips = []
    if len(pw) < 14: tips.append("Make it at least 14 characters; length matters most.")
    if not checks["Symbols"]: tips.append("Add symbols in the middle, not just at the end.")
    if issues: tips.append("Avoid words, years, and keyboard patterns. Try a random passphrase.")
    return {"score": score, "label": label, "entropy": round(bits, 1), "crack_time": humanize(seconds),
            "length": len(pw), "issues": [i for i, _ in issues], "checks": checks, "suggestions": tips, "attacks": attacks(bits), "composition": composition(pw)}


def breach_count(pw):
    """HIBP k-anonymity: only the first 5 hash chars leave this machine."""
    sha = hashlib.sha1(pw.encode()).hexdigest().upper()
    prefix, suffix = sha[:5], sha[5:]
    try:
        req = urllib.request.Request(f"https://api.pwnedpasswords.com/range/{prefix}", headers={"User-Agent": "PasswordSecurityAnalyzer"})
        body = urllib.request.urlopen(req, timeout=6).read().decode()
    except Exception:
        return None
    for line in body.splitlines():
        h, _, n = line.partition(":")
        if h == suffix: return int(n)
    return 0


def generate_password(length=16, upper=True, digits=True, symbols=True, avoid_ambiguous=True):
    pool = string.ascii_lowercase + (string.ascii_uppercase if upper else "") + (string.digits if digits else "") + ("!@#$%^&*()-_=+?" if symbols else "")
    if avoid_ambiguous: pool = "".join(c for c in pool if c not in "O0Il1|")
    while True:
        pw = "".join(secrets.choice(pool) for _ in range(length))
        if analyze(pw)["score"] >= 80 or length < 12: return pw


def generate_passphrase(words=4, sep="-", capitalize=True, add_number=True):
    out = [secrets.choice(WORDS) for _ in range(words)]
    if capitalize: out = [w.capitalize() for w in out]
    phrase = sep.join(out)
    return phrase + (sep + str(secrets.randbelow(90) + 10) if add_number else "")


def harden(pw):
    """Turn a user's memorable base into stronger candidates."""
    base = re.sub(r"[^A-Za-z]", "", pw)[:6].capitalize() or "Secure"
    sym = "!@#$%&*?"
    return [base + secrets.choice(sym) + generate_passphrase(2, secrets.choice(sym), True, True),
            generate_password(18), generate_passphrase(4)]


def analyze_dataset(text):
    rows = [r for r in csv.DictReader(io.StringIO(text)) if r.get("password")]
    groups, by_user, families, weak = defaultdict(list), defaultdict(list), defaultdict(list), []
    scores = []
    for r in rows:
        pw, user, site = r["password"], r.get("user", "?"), r.get("site", "?")
        h = hashlib.sha256(pw.encode()).hexdigest()
        groups[h].append((user, site, pw)); by_user[user].append(h)
        families[re.sub(r"[^a-z]", "", pw.lower().translate(LEET))].append((user, site, h))
        a = analyze(pw); scores.append(a["score"])
        if a["score"] < 40: weak.append({"user": user, "site": site, "masked": mask(pw), "score": a["score"], "issues": a["issues"][:2]})
    reused = [{"masked": mask(v[0][2]), "count": len(v), "accounts": [f"{u}@{s}" for u, s, _ in v]} for v in groups.values() if len(v) > 1]
    similar = []
    for fam, v in families.items():
        if len({h for _, _, h in v}) > 1 and fam:
            similar.append({"base": fam[:3] + "***", "accounts": [f"{u}@{s}" for u, s, _ in v]})
    risky = sorted(({"user": u, "reused": len(h) - len(set(h))} for u, h in by_user.items() if len(h) != len(set(h))), key=lambda x: -x["reused"])
    n = len(rows)
    risk = round(min(100, (len(weak) / max(n, 1)) * 50 + (sum(g["count"] for g in reused) / max(n, 1)) * 50))
    return {"total": n, "users": len(by_user), "avg_score": round(sum(scores) / max(n, 1)), "weak": weak, "reused": sorted(reused, key=lambda x: -x["count"]),
            "similar": similar, "risky_users": risky, "risk_index": risk,
            "distribution": [sum(1 for s in scores if lo <= s < lo + 20 or (lo == 80 and s == 100)) for lo in range(0, 100, 20)]}


def mask(pw):
    return pw[0] + "•" * max(len(pw) - 2, 1) + pw[-1] if len(pw) > 2 else "••"


# ---------- v2 features ----------
SCENARIOS = [("Online, rate-limited login", 100), ("Offline, bcrypt-protected", 1e4),
             ("Offline, fast hash (GPU rig)", 1e10), ("Nation-state cluster", 1e13)]


def attacks(bits):
    return [{"name": n, "time": humanize((2 ** bits) / 2 / r)} for n, r in SCENARIOS]


def composition(pw):
    return {"lower": sum(c.islower() for c in pw), "upper": sum(c.isupper() for c in pw),
            "digits": sum(c.isdigit() for c in pw), "symbols": sum(not c.isalnum() for c in pw)}


def batch(passwords):
    out = []
    for pw in passwords[:200]:
        a = analyze(pw)
        out.append({"masked": mask(pw), "score": a["score"], "label": a["label"], "entropy": a["entropy"],
                    "issue": a["issues"][0] if a["issues"] else "None found"})
    return {"items": out, "avg": round(sum(o["score"] for o in out) / max(len(out), 1)),
            "weak": sum(o["score"] < 40 for o in out)}


def hash_all(text):
    b, salt = text.encode(), secrets.token_hex(8)
    h = {n: hashlib.new(n, b).hexdigest() for n in ("md5", "sha1", "sha256", "sha512")}
    h["salt"] = salt
    h["salted_sha256"] = hashlib.sha256(salt.encode() + b).hexdigest()
    return h


def check_policy(pw, p):
    rules = [("At least %d characters" % p.get("min_len", 12), len(pw) >= p.get("min_len", 12))]
    if p.get("lower"): rules.append(("Has lowercase letter", bool(re.search(r"[a-z]", pw))))
    if p.get("upper"): rules.append(("Has uppercase letter", bool(re.search(r"[A-Z]", pw))))
    if p.get("digit"): rules.append(("Has a number", bool(re.search(r"\d", pw))))
    if p.get("symbol"): rules.append(("Has a symbol", bool(re.search(r"[^A-Za-z0-9]", pw))))
    if p.get("no_common"): rules.append(("Not a common password", not find_patterns(pw)))
    if p.get("no_space"): rules.append(("No spaces", " " not in pw))
    return [{"rule": r, "ok": ok} for r, ok in rules]


def generate_pin(n=6):
    while True:
        pin = "".join(secrets.choice(string.digits) for _ in range(n))
        if len(set(pin)) > 2 and pin not in "01234567890123456789" and pin[::-1] not in "01234567890123456789": return pin


def generate_pronounceable(length=14):
    cons, vow, out = "bcdfghjklmnprstvz", "aeiou", ""
    while len(out) < length - 3:
        out += secrets.choice(cons) + secrets.choice(vow) + secrets.choice(cons)
    return out.capitalize() + secrets.choice("!@#$%&*") + str(secrets.randbelow(90) + 10)
