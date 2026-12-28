# LabLink message-definition fingerprint. Reads installed .msg files only:
# no ROS import, no DDS. For each type: a hash of its fields and of every
# type it contains, with comments and spacing removed, so two distributions
# agree exactly when the wire format does.
import hashlib, json, os, re, sys

C = json.loads(sys.argv[1])
PRE = [p for p in (C.get("prefixes") or
                   os.environ.get("AMENT_PREFIX_PATH", "").split(":")) if p]
BASIC = {"bool", "byte", "char", "float32", "float64", "int8", "uint8", "int16",
         "uint16", "int32", "uint32", "int64", "uint64", "string", "wstring"}
OUT = {}


def fields(t):
    pkg, name = t.split("/")[0], t.split("/")[-1]
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", pkg) or not re.fullmatch(r"[A-Za-z0-9_]+", name):
        return None
    for p in PRE:
        f = os.path.join(p, "share", pkg, "msg", name + ".msg")
        if os.path.isfile(f):
            with open(f, encoding="utf-8", errors="replace") as h:
                return pkg, h.read(262144)
    return None


def digest(t, seen=()):
    if t in OUT:
        return OUT[t]
    if t in seen or len(seen) > 20:
        return "cycle"
    r = fields(t)
    if r is None:
        OUT[t] = None
        return None
    pkg, text = r
    rows = []
    for line in text.splitlines():
        line = " ".join(line.split("#", 1)[0].split())
        # Constants are not on the wire.
        if not line or "=" in line.replace("<=", ""):
            continue
        parts = line.split(" ")
        if len(parts) < 2:
            continue
        ty, name = parts[0], parts[1]
        base = re.match(r"[A-Za-z0-9_/]+", ty).group(0)
        if base not in BASIC:
            full = base if "/" in base else pkg + "/" + base
            if base == "Header":
                full = "std_msgs/Header"
            full = full.split("/")[0] + "/msg/" + full.split("/")[-1]
            d = digest(full, seen + (t,))
            if d is None:
                OUT[t] = None
                return None
            ty = ty.replace(base, d, 1)
        rows.append(ty + " " + name)
    OUT[t] = hashlib.sha256("\n".join(rows).encode()).hexdigest()[:16]
    return OUT[t]


try:
    print("\n@@probe " + json.dumps({t: digest(t) for t in C["types"][:80]}), flush=True)
except Exception as e:
    print("\n@@probe " + json.dumps({"error": str(e)[:200]}), flush=True)
