#!/usr/bin/env python3
"""Build + sign a Nafe12 web bundle.

Usage:
  make_bundle.py --src DIR --n 2 [--bridge 1] [--out DIR] [--based-on 122]
                 [--ks PATH] [--ks-pass PASS] [--alias k]

Checks before it writes anything:
  * exactly the 16 names the shell whitelists (no extra, none missing)
  * every file readable and non-empty
After building:
  * reopens the zip, re-hashes every file against the manifest
  * verifies the signature with the certificate pulled from the same keystore
Exit code != 0 on any failure, and it removes its outputs so a half bundle never ships.
"""
import argparse, hashlib, json, os, shutil, subprocess, sys, tempfile, zipfile, datetime

WHITE = ["index.html", "config.js", "shim.js", "app1.js", "app2.js", "qrov.js",
         "templates.js", "rcpt42.js", "manifest.webmanifest", "html5-qrcode.min.js",
         "JsBarcode.all.min.js", "qrcode.js", "pos-scan.js", "receipt-lines-safe.js",
         "pos-scan-worker.js", "zxing.min.js"]

def die(msg, outs=()):
    for f in outs:
        try: os.remove(f)
        except OSError: pass
    sys.stderr.write("FAIL: " + msg + "\n")
    sys.exit(1)

def sh(cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, **kw)
    if r.returncode != 0:
        raise RuntimeError(cmd[0] + ": " + r.stderr.decode("utf-8", "replace")[:400])
    return r.stdout

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--n", type=int, required=True)
    ap.add_argument("--bridge", type=int, default=1)
    ap.add_argument("--out", default=".")
    ap.add_argument("--based-on", default="")
    ap.add_argument("--ks", default="/tmp/sg/k.jks")
    ap.add_argument("--ks-pass", default=os.environ.get("KS_PASS", ""))
    ap.add_argument("--alias", default="k")
    ap.add_argument("--note", default="")
    a = ap.parse_args()

    src = os.path.abspath(a.src)
    if not os.path.isdir(src):
        die("source dir not found: " + src)
    have = sorted(f for f in os.listdir(src) if os.path.isfile(os.path.join(src, f)))
    missing = [f for f in WHITE if f not in have]
    extra = [f for f in have if f not in WHITE]
    if missing: die("missing files: " + ", ".join(missing))
    if extra:   die("files not in the shell whitelist: " + ", ".join(extra))

    files, total = {}, 0
    for n in WHITE:
        p = os.path.join(src, n)
        b = open(p, "rb").read()
        if not b: die("empty file: " + n)
        files[n] = hashlib.sha256(b).hexdigest()
        total += len(b)

    man = {"app": "com.khaled.nafe12", "n": a.n, "bridge": a.bridge,
           "builtAt": datetime.date.today().isoformat(), "files": files}
    if a.based_on: man["basedOn"] = int(a.based_on)
    if a.note: man["note"] = a.note

    out = os.path.abspath(a.out); os.makedirs(out, exist_ok=True)
    zpath = os.path.join(out, "bundle-%d.zip" % a.n)
    spath = os.path.join(out, "bundle-%d.sig" % a.n)
    mpath = os.path.join(out, "manifest-%d.json" % a.n)
    outs = (zpath, spath, mpath)

    if not a.ks_pass: die("no keystore password (--ks-pass or KS_PASS)")

    man_bytes = json.dumps(man, ensure_ascii=False, indent=1, sort_keys=True).encode("utf-8")
    # outputs must never survive a failed run
    open(mpath, "wb").write(man_bytes)

    tmp = tempfile.mkdtemp(prefix="bnd")
    try:
        pass
    except Exception:
        pass
    try:
        keypem = os.path.join(tmp, "key.pem"); certpem = os.path.join(tmp, "cert.pem")
        p12 = os.path.join(tmp, "ks.p12")
        sh(["keytool", "-importkeystore", "-srckeystore", a.ks, "-srcstorepass", a.ks_pass,
            "-srcalias", a.alias, "-destkeystore", p12, "-deststoretype", "PKCS12",
            "-deststorepass", a.ks_pass, "-destkeypass", a.ks_pass, "-noprompt"])
        sh(["openssl", "pkcs12", "-in", p12, "-passin", "pass:" + a.ks_pass,
            "-nocerts", "-nodes", "-out", keypem])
        sh(["openssl", "pkcs12", "-in", p12, "-passin", "pass:" + a.ks_pass,
            "-nokeys", "-clcerts", "-out", certpem])
        # sign the manifest bytes exactly as shipped
        with open(os.path.join(tmp, "manifest.json"), "wb") as f: f.write(man_bytes)
        sh(["openssl", "dgst", "-sha256", "-sign", keypem, "-out", spath,
            os.path.join(tmp, "manifest.json")])

        with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
            for n in WHITE:
                z.write(os.path.join(src, n), n)
            z.writestr("manifest.json", man_bytes)

        # self-checks
        with zipfile.ZipFile(zpath) as z:
            names = sorted(n for n in z.namelist() if n != "manifest.json")
            if names != sorted(WHITE): die("zip contents wrong", outs)
            if z.read("manifest.json") != man_bytes: die("manifest inside zip differs", outs)
            for n, h in files.items():
                if hashlib.sha256(z.read(n)).hexdigest() != h: die("hash mismatch: " + n, outs)
        pub = sh(["openssl", "x509", "-in", certpem, "-pubkey", "-noout"])
        pf = os.path.join(tmp, "pub.pem"); open(pf, "wb").write(pub)
        r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", pf, "-signature", spath,
                            os.path.join(tmp, "manifest.json")], capture_output=True)
        if r.returncode != 0: die("signature does not verify", outs)
        fp = sh(["openssl", "x509", "-in", certpem, "-noout", "-fingerprint", "-sha256"]).decode().strip()
    except RuntimeError as e:
        die(str(e), outs)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    zs = hashlib.sha256(open(zpath, "rb").read()).hexdigest()
    ss = hashlib.sha256(open(spath, "rb").read()).hexdigest()
    print("bundle   : %s  (%d bytes, sha256 %s)" % (zpath, os.path.getsize(zpath), zs))
    print("signature: %s  (%d bytes, sha256 %s)" % (spath, os.path.getsize(spath), ss))
    print("manifest : %s" % mpath)
    print("files    : %d, total %d bytes, bundle n=%d bridge=%d" % (len(files), total, a.n, a.bridge))
    print("cert     : %s" % fp)
    print("verified : signature OK, every sha256 matches")

if __name__ == "__main__":
    main()
