"""Static exact-source adaptation: OCI CPython imports only, no browser or application."""
from hashlib import sha256
from pathlib import Path
import sys

EXPECTED = "f171b7833765b835c7ab5c57c5d65342aa574f097aceeccc581b19af96c12f62"
ARCHIVE_SIZE = 53047687
ELF_SIZE = 52007457
ELF_SHA = "cc9a7e89fa9f3b807638b25f6bee0ca227136f26f5ee1c96a9af385c091fc4c9"


def only_replace(src, orig, target):
    if src.count(orig)!=1:
        raise ValueError("source anchor not unique")
    return src.replace(orig,target,1)


def assemble(exact):
    if sha256(exact).hexdigest()!=EXPECTED:
        raise ValueError("OCI source mismatch")
    src=exact.decode("utf-8")
    src=only_replace(src, '[m["python"], m["browser"]]',
                      '[dict(m["python"],size=53047687)]')
    src=only_replace(src, "OFFICIAL_ARCHIVES_MATCHED_WHEEL79_PYTHON31411_CHROMIUM_NO_RUN",
                     "OFFICIAL_ARCHIVES_MATCHED_WHEEL79_PYTHON31411_NO_BROWSER_NO_RUN")
    start=src.index("\ndef unpack_browser(")
    end=src.index("\ndef verify(",start)
    src=src[:start]+"\n"+src[end:]
    src=only_replace(src,'    py_pin = digest(py)\n',
        '    py_pin = digest(py)\n'
        '    require(py.stat().st_size == 52007457 and\n'
        '            py_pin == "cc9a7e89fa9f3b807638b25f6bee0ca227136f26f5ee1c96a9af385c091fc4c9",\n'
        '            "OFFICIAL_EXACT_CPYTHON_ARM64_MEMBER_MISMATCH")\n')
    start=src.index("    exe = unpack_browser(",src.index("def verify("))
    end=src.index("\n\ndef pair(",start)
    src=src[:start]+'''    require(prove_worker_boundary(host_net,host_mount) == cg,
            "FINAL_SCOPE_CHANGED")
    print(json.dumps({"status":"CP31411_OCI_ARM64_IMPORTS_OK_NO_BROWSER_NO_APP_NO_SEND",
                      "wheels":79,"man_sha256":pin,"python_elf_sha256":py_pin,
                      "system_openssl_sha256":digest(openssl),"representative_imports":report,
                      "browser_started":False,"application_started":False,
                      "submission_count":0},sort_keys=True))
'''+src[end:]
    src=only_replace(src, 'choices=("acquire","verify","imports","browser")',
                     'choices=("acquire","verify","imports")')
    src=only_replace(src, '("manifest","downloads","stage","chrome")',
                     '("manifest","downloads","stage")')
    src=only_replace(src, '        if args.op == "browser":\n'
                          '            browser_worker(args.chrome,args.stage)\n'
                          '            return\n','')
    compile(src,"oci_python_imports_only.py","exec")
    return src.encode("utf-8")


if __name__=="__main__":
    with Path(sys.argv[2]).open("xb") as out:
        out.write(assemble(Path(sys.argv[1]).read_bytes()))
