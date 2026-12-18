import argparse, json, sys
from .core import in_scope, resolve, check_subdomains, scan_ports, http_check, check_paths, make_report

def main(argv=None):
    p=argparse.ArgumentParser(prog="reconseeker",description="Scope-guarded web recon: DNS, subdomains, ports, HTTP headers, paths. Pure Python, no Nmap, no API keys. AUTHORIZED USE ONLY.")
    p.add_argument("host",help="target host, e.g. example.com")
    p.add_argument("--scope",required=True,help="scope file: one allowed domain per line")
    p.add_argument("--out",help="write Markdown report to this file")
    p.add_argument("--json",action="store_true",help="print JSON instead of Markdown")
    p.add_argument("--skip-ports",action="store_true")
    p.add_argument("--skip-paths",action="store_true")
    args=p.parse_args(argv)
    scope=[l.strip() for l in open(args.scope,encoding="utf-8") if l.strip() and not l.startswith("#")]
    if not in_scope(args.host,scope):
        print(f"REFUSED: {args.host} is not in scope file. No requests sent.")
        return 3
    data={"host":args.host,"ips":resolve(args.host),
          "subdomains":check_subdomains(args.host),
          "ports":[] if args.skip_ports else scan_ports(args.host),
          "http":http_check(f"https://{args.host}"),
          "paths":[] if args.skip_paths else check_paths(f"https://{args.host}")}
    if args.json:
        print(json.dumps(data,indent=2))
    else:
        report=make_report(args.host,data)
        print(report)
        if args.out:
            open(args.out,"w",encoding="utf-8").write(report)
            print(f"Report written to {args.out}")
    return 0
if __name__=="__main__":
    sys.exit(main())
