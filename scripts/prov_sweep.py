"""Run each registered protocol's measurement term (APPR stripped) inside a
prov block and check the evidence shape: six stack slots plus one (meas a)
pair per dispatched ASP, every prov:asp digest equal to sha256 of the binary
the dispatcher resolves.

    CVM_BINARY=~/.opam/5.2/bin/cvm python3 -I scripts/prov_sweep.py [protocol_id ...]

Default protocols are the quick ones; the gumbo/isolette/verus protocols run
external tools for minutes and are opt-in.
"""
import base64, hashlib, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import cvm_client, protocol_builder, protocol_loader  # noqa: E402

DEFAULT = ["hsh_sig_appr", "single_hashfile_appr", "dual_hashfile_sig_appr", "bpar_dual_hashfile"]
BUILTIN = {"SIG": "sig", "HSH": "hsh"}


def sha_b64(path):
    return base64.b64encode(hashlib.sha256(open(path, "rb").read()).digest()).decode()


def dispatched(term, out):
    """ASP ids dispatched by term, in execution order."""
    ctor, body = term.get("TERM_CONSTRUCTOR"), term.get("TERM_BODY")
    if ctor == "asp":
        ac = body.get("ASP_CONSTRUCTOR")
        if ac == "ASPC":
            out.append(body["ASP_BODY"]["ASP_ID"])
        elif ac in BUILTIN:
            out.append(BUILTIN[ac])
    elif ctor == "att":
        dispatched(body[1], out)
    elif ctor == "lseq":
        for c in body:
            dispatched(c, out)
    elif ctor in ("bseq", "bpar"):
        dispatched(body[1], out); dispatched(body[2], out)
    elif ctor == "prov":
        dispatched(body, out)
    return out


def walk(et, out):
    if not isinstance(et, dict):
        return out
    c, b = et.get("EvidenceT_CONSTRUCTOR"), et.get("EvidenceT_BODY")
    if c == "asp_evt":
        out.append(b[1]); walk(b[2], out)
    elif c == "split_evt":
        walk(b[0], out); walk(b[1], out)
    elif c in ("left_evt", "right_evt"):
        walk(b, out)
    return out


def main(ids):
    protocol_loader.load_all_protocols()
    failures = []
    for pid in ids:
        manifest, req = protocol_loader.build_from_dir(pid)
        req = req if isinstance(req, dict) else json.loads(req)
        manifest = manifest if isinstance(manifest, dict) else json.loads(manifest)
        meas_term = protocol_builder._make_measurement_term(req["TERM"])
        req["TERM"] = cvm_client.term_prov(meas_term)
        asp_bin = os.environ.get("ASP_BIN", os.path.expanduser("~/Claude_workspace/asp-libs/target/release"))
        resp = cvm_client.run_cvm(manifest, req, asp_bin, "Info")
        if not resp.get("SUCCESS"):
            print(f"BAD {pid}: {str(resp.get('PAYLOAD'))[:200]}"); failures.append(pid); continue
        raw, et = resp["PAYLOAD"][0]["RawEv"], resp["PAYLOAD"][1]
        params = walk(et, [])
        ids_in_type = [p["ASP_ID"] for p in params]
        want = dispatched(meas_term, [])
        n_meas = ids_in_type.count("prov:asp")
        # a both_paths split copies the stack evidence into each branch, so the
        # stack events may appear more than once; each copy has all four inputs
        inputs = [p["ASP_ARGS"]["input"] for p in params if p["ASP_ID"] == "prov:input"]
        ok = (n_meas == len(want) and len(inputs) % 4 == 0 and len(inputs) >= 4
              and set(inputs) == {"manifest", "session", "term", "evidence"}
              and ids_in_type.count("prov:self") == len(inputs) // 4)
        # each prov:asp slot is the digest of the binary it names
        fs_map = manifest.get("ASP_FS_MAP", {})
        for p, slot in zip(params, raw):
            if p["ASP_ID"] == "prov:asp":
                target = p["ASP_ARGS"]["asp"]
                path = os.path.join(asp_bin, fs_map.get(target, target))
                if not (os.path.isfile(path) and sha_b64(path) == slot):
                    ok = False; print(f"    prov:asp {target}: digest mismatch or missing binary {path}")
        print(("OK  " if ok else "BAD ") + f"{pid}: {len(raw)} slots, {n_meas} measured ASPs of {len(want)} dispatched {want}")
        if not ok:
            failures.append(pid)
    print("\nPASS" if not failures else f"\nFAIL: {failures}")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:] or DEFAULT))
