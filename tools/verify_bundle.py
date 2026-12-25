#!/usr/bin/env python3
"""Verify a Nafe12 bundle from outside (the reference the shell's Java must match).

Usage:
  verify_bundle.py --zip bundle-N.zip --sig bundle-N.sig --cert cert.pem
                   [--expect-n N] [--expect-fingerprint AA:BB:...]

Checks: zip parses, exactly the 16 whitelisted names + manifest.json, every file's
sha256 matches the manifest, the signature over the manifest bytes verifies with the
given certificate, and the certificate fingerprint matches the pinned one.
Exit code 0 only if everything passes.
"""
import argparse, hashlib, json, subprocess, sys, tempfile, zipfile, os

WHITE = ["index.html","config.js","shim.js","app1.js","app2.js","qrov.js","templates.js",
         "rcpt42.js","manifest.webmanifest","html5-qrcode.min.js","JsBarcode.all.min.js",
         "qrcode.js","pos-scan.js","receipt-lines-safe.js","pos-scan-worker.js","zxing.min.js"]

def fail(m):
    print("FAIL: " + m); sys.exit(1)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--zip", required=True); ap.add_argument("--sig", required=True)
    ap.add_argument("--cert", required=True); ap.add_argument("--expect-n", type=int)
    ap.add_argument("--expect-fingerprint", default="")
    a = ap.parse_args()

    if a.expect_fingerprint:
        fp = subprocess.run(["openssl","x509","-in",a.cert,"-noout","-fingerprint","-sha256"],
                            capture_output=True).stdout.decode().strip().split("=")[-1]
        if fp.replace(":", "").lower() != a.expect_fingerprint.replace(":", "").lower():
            fail("certificate fingerprint mismatch: " + fp)

    with zipfile.ZipFile(a.zip) as z:
        names = z.namelist()
        if "manifest.json" not in names: fail("no manifest.json in zip")
        body = z.read("manifest.json")
        man = json.loads(body)
        got = sorted(n for n in names if n != "manifest.json")
        if got != sorted(WHITE): fail("zip names differ from whitelist: " + str(set(got) ^ set(WHITE)))
        for n, h in man["files"].items():
            if hashlib.sha256(z.read(n)).hexdigest() != h: fail("hash mismatch: " + n)
        if a.expect_n is not None and man.get("n") != a.expect_n:
            fail("bundle number %s != expected %s" % (man.get("n"), a.expect_n))

    tmp = tempfile.mkdtemp()
    try:
        mp = os.path.join(tmp, "manifest.json"); open(mp, "wb").write(body)
        pub = os.path.join(tmp, "pub.pem")
        open(pub, "wb").write(subprocess.run(["openssl","x509","-in",a.cert,"-pubkey","-noout"],
                                             capture_output=True).stdout)
        r = subprocess.run(["openssl","dgst","-sha256","-verify",pub,"-signature",a.sig,mp],
                           capture_output=True)
        if r.returncode != 0: fail("signature does not verify")
    finally:
        for f in ("manifest.json","pub.pem"):
            try: os.remove(os.path.join(tmp, f))
            except OSError: pass
        os.rmdir(tmp)
    print("OK: n=%s bridge=%s files=%d signature verified" % (man.get("n"), man.get("bridge"), len(man["files"])))

if __name__ == "__main__":
    main()
