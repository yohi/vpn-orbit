"""Opt-in Linux sing-box probe and Tokyo profile producer (no cloud writes).

The legacy privileged Stage 1 verifier is independent. This path uses a
loopback authenticated proxy and the OpenVPN endpoint's internal stack.
"""
from __future__ import annotations

import argparse
import copy
from dataclasses import dataclass
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

from .geoip import GeoDecision, lookup_geoip
from .phase1 import Candidate, build_config, convert_ovpn, fetch_catalog, parse_catalog, require_global_ipv4
from .phase2 import merge_profiles, write_config

ECHO = "https://api.ipify.org/"
SCAN_LIMIT = 60
POOL_MIN = 2
POOL_MAX = 5


@dataclass(frozen=True)
class Verified:
    candidate: Candidate
    remote: dict
    exit_ip: str
    verified_at: int  # Unix milliseconds


def probe_config(endpoint: dict, port: int, password: str) -> dict:
    ep = copy.deepcopy(endpoint)
    ep["system"] = False
    cfg = build_config(ep)
    cfg["inbounds"] = [{
        "type": "mixed", "tag": "probe-in", "listen": "127.0.0.1",
        "listen_port": port,
        "users": [{"username": "probe", "password": password}],
        "set_system_proxy": False,
    }]
    cfg["route"] = {"final": ep["tag"]}
    return cfg


def discover(candidates, geo, limit: int):
    # GeoIP is a priority hint, not a witness of the VPN egress.
    unique = {}
    for candidate in candidates:
        unique.setdefault(candidate.ip, candidate)
        if len(unique) == SCAN_LIMIT:
            break
    ranked = [(geo(c.ip).value, i, c) for i, c in enumerate(unique.values())]
    return [c for _, _, c in sorted(ranked, key=lambda x: x[:2])[:limit]]


def local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def echo_ip(curl: str, *, proxy: tuple[int, str] | None = None,
            timeout: int = 5) -> str | None:
    args = [curl, "-q", "--silent", "--fail", "--proto", "=https",
            "--connect-timeout", str(timeout), "--max-time", str(timeout),
            "--max-filesize", "64"]
    if proxy is None:
        args += ["--proxy", "", "--noproxy", "*"]
    else:
        port, password = proxy
        args += ["--proxy", f"socks5h://127.0.0.1:{port}",
                 "--proxy-user", f"probe:{password}", "--noproxy", ""]
    try:
        result = subprocess.run(
            args + [ECHO], capture_output=True, timeout=timeout + 1,
            check=False, env={"PATH": os.defpath, "LANG": "C"},
        )
        if result.returncode or len(result.stdout) > 64:
            return None
        return require_global_ipv4(result.stdout.decode("ascii").strip())
    except (OSError, ValueError, UnicodeError, subprocess.TimeoutExpired):
        return None


def check_config(binary: str, path: Path, timeout: float = 10) -> bool:
    try:
        result = subprocess.run(
            [binary, "check", "-c", str(path)], stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=timeout, check=False,
        )
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def verify_candidate(candidate: Candidate, *, binary: str, curl: str,
                     baseline: str, geo, timeout: int) -> Verified | None:
    endpoint = convert_ovpn(candidate.profile, expected_ip=candidate.ip)
    port, password = local_port(), secrets.token_hex(24)
    proxy = (port, password)
    deadline = time.monotonic() + timeout
    observed = None
    with tempfile.TemporaryDirectory(prefix="vpn-orbit-probe-") as directory:
        path = Path(directory) / "probe.json"
        write_config(path, probe_config(endpoint, port, password))
        if not check_config(binary, path, min(10, timeout)):
            return None
        if time.monotonic() >= deadline:
            return None
        process = subprocess.Popen(
            [binary, "run", "-c", str(path)], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            while process.poll() is None and deadline - time.monotonic() >= 2:
                observed = echo_ip(
                    curl, proxy=proxy,
                    timeout=max(1, min(5, int(deadline - time.monotonic()) - 1)),
                )
                if observed is not None:
                    break
                time.sleep(0.25)
            if process.poll() is not None:
                observed = None
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
        # Negative control: the stopped local proxy must not carry the request.
        # This is not a proof of an iOS OS-level kill switch.
        if echo_ip(curl, proxy=proxy, timeout=3) is not None:
            raise RuntimeError("stopped_proxy_still_reachable")
    if observed is None or observed == baseline or geo(observed) != GeoDecision.TOKYO:
        return None
    remote = {key: endpoint[key] for key in ("server", "server_port", "network")}
    return Verified(candidate, remote, observed, int(time.time() * 1000))


def select_profile(verified: list[Verified], max_servers: int) -> tuple[dict, list[Verified]]:
    selection = merge_profiles(
        [(str(i), v.candidate.profile) for i, v in enumerate(verified)],
        max_servers=max_servers, allow_ca_union=False,
    )
    selected = [verified[int(i)] for i in selection.accepted]
    if selection.endpoint["servers"] != [v.remote for v in selected]:
        raise RuntimeError("verified_remote_mismatch")
    return build_config(selection.endpoint), selected


def make_snapshot(profile: dict, selected: list[Verified], baseline: str,
                  allow_public_keys: bool) -> dict:
    ep = profile["endpoints"][0]
    tls = ep["tls"]
    if (tls.get("client_key") or tls.get("control_wrap")) and not allow_public_keys:
        raise ValueError("publication_of_shared_keys_not_approved")
    if any(ep.get(k, "vpn") != "vpn" for k in ("username", "password")):
        raise ValueError("nonpublic_credentials_not_approved")
    return {
        "version": 1, "updatedAt": min(v.verified_at for v in selected),
        "baseline": baseline, "profile": profile,
        "observations": [
            {**v.remote, "exit_ip": v.exit_ip, "verified_at": v.verified_at}
            for v in selected
        ],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="explicitly opt in to public VPN probes")
    parser.add_argument("--output-dir", type=Path, required=True, help="new private directory, outside repository")
    parser.add_argument("--max-candidates", type=int, choices=range(1, 31), default=20)
    parser.add_argument("--max-servers", type=int, choices=range(POOL_MIN, POOL_MAX + 1), default=5)
    parser.add_argument("--timeout", type=int, choices=range(5, 61), default=60)
    parser.add_argument("--prepare-publication", action="store_true", help="create a local KV snapshot, never upload")
    parser.add_argument("--allow-public-client-keys", action="store_true",
                        help="only after confirming/approving all selected shared keys as public")
    args = parser.parse_args(argv)
    if not args.live:
        parser.error("--live is required; no network activity without explicit opt-in")
    if args.allow_public_client_keys and not args.prepare_publication:
        parser.error("--allow-public-client-keys requires --prepare-publication")
    binary, curl = shutil.which("sing-box"), shutil.which("curl")
    key = os.environ.get("IPAPI_IS_API_KEY", "").strip()
    if not binary or not curl or not key or args.output_dir.exists():
        print("BLOCKED: require sing-box, curl, IPAPI_IS_API_KEY and a new output directory", file=sys.stderr)
        return 2
    if os.geteuid() == 0:
        print("BLOCKED: run as an unprivileged user", file=sys.stderr)
        return 2
    if args.output_dir.resolve().is_relative_to(Path(__file__).resolve().parent.parent):
        print("BLOCKED: output must be outside the repository", file=sys.stderr)
        return 2
    geo = lambda ip: lookup_geoip(ip, api_key=key)
    try:
        baseline = echo_ip(curl)
        if baseline is None:
            raise RuntimeError("baseline_unavailable")
        candidates = discover(parse_catalog(fetch_catalog()), geo, args.max_candidates)
        verified = []
        for i, candidate in enumerate(candidates, 1):
            witness = verify_candidate(candidate, binary=binary, curl=curl,
                                       baseline=baseline, geo=geo, timeout=args.timeout)
            if witness is not None:
                verified.append(witness)
            print(f"candidate {i}/{len(candidates)}: {'TOKYO' if witness else 'NOT_VERIFIED'}", flush=True)
            if len(verified) >= args.max_servers:
                try:
                    _, group = select_profile(verified, args.max_servers)
                    if len(group) >= args.max_servers:
                        break
                except ValueError:
                    pass
        if len(verified) < POOL_MIN:
            print(f"PARTIAL: Tokyo witnesses={len(verified)}; no multi-server profile")
            return 1
        profile, selected = select_profile(verified, args.max_servers)
        if echo_ip(curl) != baseline:
            raise RuntimeError("baseline_changed")
        with tempfile.TemporaryDirectory(prefix="vpn-orbit-check-") as directory:
            path = Path(directory) / "profile.json"
            write_config(path, profile)
            if not check_config(binary, path):
                raise RuntimeError("final_profile_check_failed")
        args.output_dir.mkdir(mode=0o700, parents=False, exist_ok=False)
        write_config(args.output_dir / "profile.json", profile)
        if args.prepare_publication:
            snapshot = make_snapshot(profile, selected, baseline, args.allow_public_client_keys)
            write_config(args.output_dir / "pool.json", snapshot)
        print(f"PROFILE_READY: verified={len(verified)}, compatible={len(selected)}")
        print("iOS connection, outage recovery and leak prevention: NOT_RUN")
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        # Never print exceptions containing candidate configs or credentials.
        print("NOT_VERIFIED: pipeline stopped; no publication performed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
