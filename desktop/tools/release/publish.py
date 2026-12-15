#!/usr/bin/env python3
"""Puts the update feed (desktop/tools/release/feed.sh) in the bucket a running Argonis Desktop reads it from.

    publish.py <channel> <dir>             uploads <dir>/argonis-desktop-*.gz, then <dir>/update.json
    publish.py --self-test                 checks the request signing against AWS's own example

The bucket is Cloudflare R2 (S3 API, region "auto"); its public address is `UPDATES_URL` in
desktop/crates/argonis-desktop/src/common/version.rs. The files land in `desktop/<channel>/`
(`stable`: the only channel the app reads today). The program goes first and the manifest
last, so the manifest never names a program that is not there yet.

From the environment (the workflows take the two keys from the repository's secrets):
    R2_ENDPOINT            https://<account>.r2.cloudflarestorage.com
    R2_BUCKET              argonis
    R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY

Python's standard library only: nothing to install on the runner.
"""

import datetime
import hashlib
import hmac
import os
import sys
import urllib.error
import urllib.parse
import urllib.request


def _hmac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


def authorization(method, host, path, headers, payload_hash, key_id, secret, region, amz_date):
    """The AWS Signature Version 4 `Authorization` header of one S3 request.

    `headers`: the headers that are signed, besides `host` (lower-case names).
    `path`: already percent-encoded. No query string (none is used here).
    """
    signed = dict(headers, host=host)
    names = sorted(signed)
    canonical = "\n".join(
        [method, path, "", "".join(f"{n}:{signed[n].strip()}\n" for n in names), ";".join(names), payload_hash]
    )
    day = amz_date[:8]
    scope = f"{day}/{region}/s3/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    k = _hmac(_hmac(_hmac(_hmac(("AWS4" + secret).encode(), day), region), "s3"), "aws4_request")
    signature = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    return f"AWS4-HMAC-SHA256 Credential={key_id}/{scope},SignedHeaders={';'.join(names)},Signature={signature}"


def put(endpoint, bucket, key, body, content_type, key_id, secret):
    url = urllib.parse.urlsplit(endpoint)
    path = "/" + urllib.parse.quote(f"{bucket}/{key}")
    payload_hash = hashlib.sha256(body).hexdigest()
    amz_date = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    signed = {"x-amz-content-sha256": payload_hash, "x-amz-date": amz_date}
    auth = authorization("PUT", url.netloc, path, signed, payload_hash, key_id, secret, "auto", amz_date)
    request = urllib.request.Request(
        f"{url.scheme}://{url.netloc}{path}",
        data=body,
        method="PUT",
        # The app must see a new version at its next look: nothing in between keeps an old copy
        headers={**signed, "Authorization": auth, "Content-Type": content_type, "Cache-Control": "no-cache"},
    )
    try:
        with urllib.request.urlopen(request, timeout=300) as answer:
            answer.read()
    except urllib.error.HTTPError as e:
        # (the answer's text says why; it never holds the secret)
        sys.exit(f"publish.py: {key}: HTTP {e.code} {e.read().decode(errors='replace')[:300]}")
    except urllib.error.URLError as e:
        sys.exit(f"publish.py: {key}: {e.reason}")
    print(f"publish.py: {key} ({len(body)} bytes)")


def self_test():
    # "Signature Calculations for the Authorization Header", GET Object example of the
    # Amazon S3 API reference
    empty = hashlib.sha256(b"").hexdigest()
    got = authorization(
        "GET",
        "examplebucket.s3.amazonaws.com",
        "/test.txt",
        {"range": "bytes=0-9", "x-amz-content-sha256": empty, "x-amz-date": "20130524T000000Z"},
        empty,
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "us-east-1",
        "20130524T000000Z",
    )
    want = (
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,"
        "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,"
        "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    )
    if got != want:
        sys.exit(f"publish.py: signing is wrong\n  got  {got}\n  want {want}")
    print("publish.py: signing matches the reference example")


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if len(argv) != 2 or argv[0] not in ("stable",):
        sys.exit("usage: publish.py stable <dir>  |  publish.py --self-test")
    channel, folder = argv
    try:
        endpoint, bucket = os.environ["R2_ENDPOINT"].rstrip("/"), os.environ["R2_BUCKET"]
        key_id, secret = os.environ["R2_ACCESS_KEY_ID"], os.environ["R2_SECRET_ACCESS_KEY"]
    except KeyError as e:
        sys.exit(f"publish.py: {e.args[0]} is not set")
    programs = sorted(f for f in os.listdir(folder) if f.startswith("argonis-desktop-") and f.endswith(".gz"))
    manifest = os.path.join(folder, "update.json")
    if not programs or not os.path.isfile(manifest):
        sys.exit(f"publish.py: no feed in {folder} (run feed.sh first)")
    for name in programs:
        with open(os.path.join(folder, name), "rb") as f:
            put(endpoint, bucket, f"desktop/{channel}/{name}", f.read(), "application/gzip", key_id, secret)
    with open(manifest, "rb") as f:
        put(endpoint, bucket, f"desktop/{channel}/update.json", f.read(), "application/json", key_id, secret)


if __name__ == "__main__":
    main(sys.argv[1:])
