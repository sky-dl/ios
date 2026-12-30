import json, os, pathlib, plistlib, subprocess, urllib.request, zipfile

root = pathlib.Path(os.environ["RUNNER_TEMP"]) / "dh-sign"
root.mkdir(exist_ok=True)
base = "https://ios-cert-app.pages.dev"
headers = {"Authorization": "Bearer " + os.environ["IOS_SIGNING_TOKEN"], "User-Agent": "dh-sign/1.0"}
def request(path, data=None, method=None):
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    return urllib.request.urlopen(req, timeout=180)
with request("/api/signing/internal/dh-source") as r, (root / "source.ipa").open("wb") as f:
    import shutil
    shutil.copyfileobj(r, f)
with request("/api/signing/internal/dh-signing-profiles", b"", "POST") as r:
    with zipfile.ZipFile(__import__("io").BytesIO(r.read())) as z:
        for name in ["signing.p12", "main.mobileprovision", "tunnel.mobileprovision"]:
            (root / name).write_bytes(z.read(name))
old = "com.dh.accelerator.ios"
new = "com.skyshadan.dhaccelerator.ios"
def replace(value):
    if isinstance(value, str): return value.replace(old, new)
    if isinstance(value, list): return [replace(x) for x in value]
    if isinstance(value, dict): return {k:replace(v) for k,v in value.items()}
    return value
with zipfile.ZipFile(root / "source.ipa") as src, zipfile.ZipFile(root / "prepared.ipa", "w") as dst:
    for item in src.infolist():
        if item.filename.endswith("embedded.mobileprovision") or "/_CodeSignature/" in item.filename:
            continue
        data = src.read(item)
        if item.filename.endswith("Info.plist"):
            data = plistlib.dumps(replace(plistlib.loads(data)), fmt=plistlib.FMT_BINARY)
        dst.writestr(item, data)
out = root / (new + ".ipa")
subprocess.run([".tools/zsign","-f","-k",str(root/"signing.p12"),"-p",os.environ["CERT_PASSWORD"],
                "-m",str(root/"main.mobileprovision"),"-m",str(root/"tunnel.mobileprovision"),
                "-z","1","-o",str(out),str(root/"prepared.ipa")], check=True)
with zipfile.ZipFile(out) as z:
    profiles=[n for n in z.namelist() if n.endswith("embedded.mobileprovision")]
    if len(profiles)!=2: raise RuntimeError("Missing embedded profiles")
    for n in profiles:
        if b"packet-tunnel-provider" not in z.read(n): raise RuntimeError("Missing tunnel entitlement")
import urllib.parse
def upload(name, data):
    query=urllib.parse.urlencode({"name":name,"scope":""})
    with request("/api/sky-upload/object?"+query,data,"PUT") as r: r.read()
upload(new+".ipa",out.read_bytes())
public="https://pub-6f7ffe944e2948a19530df1f8bd6fc9f.r2.dev/sky/"
manifest={"items":[{"assets":[{"kind":"software-package","url":public+new+".ipa"}],
                    "metadata":{"bundle-identifier":new,"bundle-version":"12","kind":"software","title":"DH Accelerator"}}]}
upload(new+".plist",plistlib.dumps(manifest))
print("Published",new)
