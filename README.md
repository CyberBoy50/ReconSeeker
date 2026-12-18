# ReconSeeker

Scope-guarded web reconnaissance in pure Python: DNS resolution, subdomain
enumeration, TCP port scan, HTTP security-header check and common-path
discovery, written up as a Markdown report. No Nmap binary, no Shodan API
key, no dependencies - standard library only, runs on Windows and Kali.

Inspired by naodEthiop/web_recon_tool (25 stars, MIT), a Go recon CLI that
needs Nmap and a Shodan key. ReconSeeker is original code with both hard
dependencies removed, plus a scope-file guard: it refuses any host that is
not in your scope file before sending a single request.

**AUTHORIZED USE ONLY** - only scan systems you own or have written
permission to test.

## Quick start

Step 1 - clone and enter:
```bash
git clone https://github.com/CyberBoy50/ReconSeeker.git
cd ReconSeeker
```
Expected: a `ReconSeeker` folder with `reconseeker/`, `examples/`, `tests/`.

Step 2 - write your scope file (one allowed domain per line):
```bash
cat examples/scope.txt
```
Expected: `example.com`

Step 3 - run recon on an in-scope host:
```bash
python3 -m reconseeker example.com --scope examples/scope.txt --out report.md
```
Expected: a Markdown report printed and saved to `report.md` with IPs,
subdomains, open ports, HTTP status/headers and interesting paths.

Step 4 - try an out-of-scope host (the guard must refuse):
```bash
python3 -m reconseeker google.com --scope examples/scope.txt
```
Expected: `REFUSED: google.com is not in scope file. No requests sent.`

## Options

- `--json` - machine-readable output
- `--skip-ports` / `--skip-paths` - faster, lighter runs
- `--out FILE` - save the Markdown report

## Tests

```bash
python3 -m unittest discover -s tests -v
```
Expected: all tests pass.

## License

MIT - see LICENSE. Upstream inspiration credited above; no upstream code copied.
