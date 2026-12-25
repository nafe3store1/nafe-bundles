# nafe-bundles

باندلات واجهة نافع ١٢ (الويب) — موقّعة. التطبيق بيقرا **أعلى رقم باندل**، مش `releases/latest`.
الـAPK نفسه بيفضل على `releases/latest` في ريبو `nafe-app`.

## الإصدار
كل إصدار بتاج `b<N>` وفيه أصلين:
- `bundle-<N>.zip` — 16 ملف (نفس ليستة الشيل) + `manifest.json`
- `bundle-<N>.sig` — توقيع SHA256withRSA على بايتات `manifest.json` بمفتاح Khaled Life
  (cert SHA-256: `3199ebc53363c3304423408e1da83da8cf16a3378f0e41021dabf2b48884f8ce`)

`manifest.json`:
```json
{"app":"com.khaled.nafe12","n":1,"bridge":1,"builtAt":"2026-12-25",
 "files":{"app2.js":"<sha256>", "...":"..."}}
```
`bridge` = أقل إصدار شيل يقدر يشغّل الباندل. الشيل بيرفض أي باندل `bridge` فيه أعلى من اللي عنده.

## البناء والتوقيع
```bash
KS_PASS=... tools/make_bundle.py --src <dir فيه الـ16 ملف> --n 2 --bridge 1 --based-on 122 \
  --ks /tmp/sg/k.jks --alias k --out out/
```
السكربت بيرفض (وما بيسيبش أي ملف ناتج): ملف ناقص، ملف زيادة مش في الليستة، ملف فاضي،
باسورد مفتاح غلط، توقيع ما بيتحققش، أو أي sha256 مش مطابق.

## التحقق من بره
```bash
tools/verify_bundle.py --zip bundle-1.zip --sig bundle-1.sig --cert cert.pem \
  --expect-n 1 --expect-fingerprint 3199ebc5...f8ce
```

## الإصدار 1
`b1` = نفس محتوى أصول 122 حرفيًا (16 ملف، صفر تغيير في السلوك) — اختبار للميكانيكا فقط.
