#!/bin/sh
# Prints, for each contract, the length and SHA-256 of its runtime bytecode with every solc CBOR metadata blob removed:
# the trailing one, and, inside the factory, the one embedded with the client contract's creation code (the factory
# deploys `new WhiteBeard(...)`, so its runtime carries WhiteBeard's whole creation code, metadata included). The
# metadata carries the solc metadata hash, which changes with every comment edit and can differ between platforms;
# everything else is the code that runs, so this figure is reproducible from the sources with the toolchain in
# foundry.toml. `--check` compares each figure with `runtimeCodeStrippedSha256` in code-hashes.json (the published
# record) and exits 1 on any difference.
# Usage, from the project root after `forge build`:  sh scripts/runtime-hashes.sh [--check [code-hashes.json]]
set -e
CHECK=""; RECORD="code-hashes.json"
[ "$1" = "--check" ] && { CHECK=1; [ -n "$2" ] && RECORD="$2"; }
python3 - "$CHECK" "$RECORD" <<'PY'
import json,sys,hashlib
check,record=sys.argv[1:3]
NAMES=["WhiteBeardWebAuthnVerifier","WhiteBeardRegistry","WhiteBeardFactory","WhiteBeard","WhiteBeardPayoutVault","WhiteBeardDividend"]
def art(n): return json.load(open(f"out/{n}.sol/{n}.json"))
MARKER=b"\xa2\x64ipfs\x58\x22"   # the start of every solc CBOR metadata map: {"ipfs": <34 bytes>, "solc": <3 bytes>}
def blobs(code):                   # every metadata blob in a bytecode as (start, length incl. the 2-byte length suffix)
    out=[]; i=code.find(MARKER)
    while i>=0:
        for L in range(40,120):    # the blob ends with its own length, big-endian, in two bytes
            if i+L+2<=len(code) and int.from_bytes(code[i+L:i+L+2],"big")==L: out.append((i,L+2)); break
        i=code.find(MARKER,i+1)
    return out
def strip(code):                   # trailing metadata removed, every embedded blob zeroed
    b=blobs(code)
    if b and b[-1][0]+b[-1][1]==len(code): code=code[:b[-1][0]]; b=b[:-1]
    for start,length in b: code=code[:start]+bytes(length)+code[start+length:]
    return code
status=0
for name in NAMES:
    code=strip(bytes.fromhex(art(name)["deployedBytecode"]["object"][2:]))
    digest=hashlib.sha256(code).hexdigest()
    line=f"{name:28s} {len(code):6d} bytes  {digest}"
    if check:
        want=json.load(open(record)).get(name,{}).get("runtimeCodeStrippedSha256")
        if want!=digest: print(line+f"  MISMATCH (record {want})"); status=1
        else: print(line+"  ok")
    else: print(line)
sys.exit(status)
PY
