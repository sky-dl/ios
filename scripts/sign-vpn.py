import io, json, os, pathlib, plistlib, re, shutil, subprocess, urllib.parse, urllib.request, zipfile

root = pathlib.Path(os.environ["RUNNER_TEMP"]) / "vpn-sign"
root.mkdir(exist_ok=True)
base = "https://ios-cert-app.pages.dev"
headers = {"Authorization": "Bearer " + os.environ["IOS_SIGNING_TOKEN"], "User-Agent": "vpn-sign/1.0"}
def request(path, data=None, method=None, content_type=None):
    h = dict(headers)
    if content_type: h["Content-Type"] = content_type
    return urllib.request.urlopen(urllib.request.Request(base + path, data=data, headers=h, method=method), timeout=180)

bundle = os.environ["BUNDLE"].strip()
if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,179}", bundle): raise ValueError("Invalid bundle")
with request("/api/signing/internal/vpn-source") as r, (root/"source.ipa").open("wb") as f:
    shutil.copyfileobj(r, f)
with zipfile.ZipFile(root/"source.ipa") as src:
    names = src.namelist()
    main = [n for n in names if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", n)]
    ext = [n for n in names if re.fullmatch(r"Payload/[^/]+\.app/PlugIns/[^/]+\.appex/Info\.plist", n)]
    if len(main)!=1 or not ext: raise ValueError("Expected main app and extensions")
    info = plistlib.loads(src.read(main[0]))
    old = info["CFBundleIdentifier"]
    mapping = {old:bundle}
    for n in ext:
        e = plistlib.loads(src.read(n))
        ident = e["CFBundleIdentifier"]
        if not ident.startswith(old+"."): raise ValueError("Extension not paired")
        mapping[ident] = bundle + ident[len(old):]
    if not any(plistlib.loads(src.read(n)).get("NSExtension",{}).get("NSExtensionPointIdentifier")=="com.apple.networkextension.packet-tunnel" for n in ext):
        raise ValueError("Packet tunnel extension missing")
    bundles = list(mapping)
    payload = json.dumps({"bundles":bundles}).encode()
    with request("/api/signing/internal/vpn-profiles",payload,"POST","application/json") as r:
        with zipfile.ZipFile(io.BytesIO(r.read())) as profiles:
            (root/"signing.p12").write_bytes(profiles.read("signing.p12"))
            teams = set()
            for i,b in enumerate(bundles):
                raw=profiles.read(str(i)+".mobileprovision")
                start,end=raw.find(b"<?xml"),raw.find(b"</plist>")
                if start<0 or end<0: raise ValueError("Invalid profile")
                p=plistlib.loads(raw[start:end+8])
                team=p["TeamIdentifier"][0]
                ent=p["Entitlements"]
                if ent.get("application-identifier")!=team+"."+b or ent.get("com.apple.developer.team-identifier")!=team:
                    raise ValueError("Profile team or bundle mismatch")
                teams.add(team)
                (root/(str(i)+".mobileprovision")).write_bytes(raw)
            if len(teams)!=1: raise ValueError("Profile teams differ")
    def replace(v):
        if isinstance(v,str): return mapping.get(v,v)
        if isinstance(v,list): return [replace(x) for x in v]
        if isinstance(v,dict): return {k:replace(x) for k,x in v.items()}
        return v
    with zipfile.ZipFile(root/"prepared.ipa","w") as dst:
        for item in src.infolist():
            if item.filename.endswith("embedded.mobileprovision") or "/_CodeSignature/" in item.filename: continue
            data=src.read(item)
            if item.filename.endswith("Info.plist"):
                data=plistlib.dumps(replace(plistlib.loads(data)),fmt=plistlib.FMT_BINARY)
            dst.writestr(item,data)
out=root/(bundle+".ipa")
args=[".tools/zsign","-f","-k",str(root/"signing.p12"),"-p",os.environ["CERT_PASSWORD"]]
for i in range(len(bundles)): args+=["-m",str(root/(str(i)+".mobileprovision"))]
subprocess.run(args+["-z","1","-o",str(out),str(root/"prepared.ipa")],check=True)
with zipfile.ZipFile(out) as z:
    profiles=[n for n in z.namelist() if n.endswith("embedded.mobileprovision")]
    if len(profiles)!=len(bundles): raise ValueError("Missing embedded profiles")
    for n in profiles:
        raw=z.read(n); start,end=raw.find(b"<?xml"),raw.find(b"</plist>")
        p=plistlib.loads(raw[start:end+8])
        if p["TeamIdentifier"][0] not in teams: raise ValueError("Signed profile team mismatch")
def upload(name,data):
    query=urllib.parse.urlencode({"name":name,"scope":""})
    with request("/api/sky-upload/object?"+query,data,"PUT","application/octet-stream") as r: r.read()
public="https://pub-6f7ffe944e2948a19530df1f8bd6fc9f.r2.dev/sky/"
upload(bundle+".ipa",out.read_bytes())
manifest={"items":[{"assets":[{"kind":"software-package","url":public+bundle+".ipa"}],
                    "metadata":{"bundle-identifier":bundle,"bundle-version":str(info["CFBundleVersion"]),"kind":"software","title":str(info.get("CFBundleDisplayName",info.get("CFBundleName",bundle)))}}]}
upload(bundle+".plist",plistlib.dumps(manifest))
print("Published",bundle)
