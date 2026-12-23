#!/usr/bin/env python3
"""Measures a running tunnel over a real link, or the same path without a VPN. No root needed,
except to use vpnctl when its socket is root-only. See README.md.

  real_link.py tunnel 10.8.0.1 [--rounds 3] [--server-status 'ssh host docker exec ...']
  real_link.py raw 203.0.113.10 [--rates 100,200,400,700]

An iperf3 server must run at the given address. `tunnel` switches tunnel.udp_enabled, and sets it
back at the end.
"""
import argparse
import json
import pathlib
import re
import shlex
import statistics
import subprocess
import sys
import time

DIRECTIONS = {"down": ["-R"], "up": []}


def run(command, timeout=60):
    """Runs a command. Returns its output, or raises RuntimeError with what it said."""
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RuntimeError(f"{shlex.join(command)}: {error}") from error
    if done.returncode:
        text = done.stderr or done.stdout
        # iperf3 -J puts its error into the JSON on stdout.
        reason = re.search(r'"error":\s*"(.*)"', text)
        raise RuntimeError(f"{shlex.join(command)}: {reason[1] if reason else text.strip()}")
    return done.stdout


def fields(text):
    """The key=value pairs of a status answer, in one line or several."""
    return dict(re.findall(r"(\w+)=(\S+)", text))


def iperf(address, port, seconds, extra):
    """One iperf3 run. Returns its JSON result."""
    command = ["iperf3", "-c", address, "-p", str(port), "-t", str(seconds), "-J", *extra]
    return json.loads(run(command, seconds + 30))["end"]


def udp_errors():
    """The kernel's UDP counters of this network namespace."""
    names, values = [line.split()[1:] for line in
                     pathlib.Path("/proc/net/snmp").read_text().splitlines()
                     if line.startswith("Udp:")]
    counters = dict(zip(names, map(int, values)))
    return {name: counters[name] for name in ("RcvbufErrors", "SndbufErrors", "InErrors")}


def tun_drops(interface):
    folder = pathlib.Path("/sys/class/net") / interface / "statistics"
    try:
        return {name: int((folder / name).read_text()) for name in ("tx_dropped", "rx_dropped")}
    except OSError:
        return {}


def cpu_seconds(name):
    """User and system time of the newest process with this name, or None."""
    found = subprocess.run(["pgrep", "-n", "-x", name], capture_output=True, text=True)
    if found.returncode:
        return None
    stat = pathlib.Path(f"/proc/{found.stdout.strip()}/stat").read_text()
    user, system = stat.rsplit(")", 1)[1].split()[11:13]
    return (int(user) + int(system)) / 100


class Tunnel:
    def __init__(self, options):
        self.vpnctl = shlex.split(options.vpnctl)
        self.server_status = shlex.split(options.server_status or "")

    def status(self):
        return fields(run([*self.vpnctl, "status"]))

    def use(self, transport):
        """Switches the tunnel and waits until its data goes that way."""
        value = "true" if "udp" == transport else "false"
        run([*self.vpnctl, "set", "tunnel.udp_enabled", value])
        for _ in range(100):
            status = self.status()
            if "RUNNING" == status.get("state") and transport == status.get("transport"):
                return
            time.sleep(0.1)
        raise RuntimeError(f"the tunnel didn't switch to {transport}: {status}")

    def snapshot(self, interface):
        client = self.status()
        server = fields(run(self.server_status)) if self.server_status else {}
        numbers = ("rx_packets", "tx_packets", "dropped")
        return {
            **{f"client_{n}": int(client[n]) for n in numbers},
            **{f"server_{n}": int(server[n]) for n in numbers if n in server},
            **udp_errors(),
            **{f"tun_{k}": v for k, v in tun_drops(interface).items()},
        }


def loss_percent(sent, received):
    return 100 * (sent - received) / sent if 0 < sent else 0.0


def measure_tunnel(options, tunnel, transport, direction):
    extra = [*DIRECTIONS[direction], "-O", "1"]
    if options.congestion:
        extra += ["-C", options.congestion]
    if 1 < options.parallel:
        extra += ["-P", str(options.parallel)]
    before, cpu = tunnel.snapshot(options.interface), cpu_seconds("vpn-client")
    end = iperf(options.address, options.port, options.seconds, extra)
    cpu_after = cpu_seconds("vpn-client")
    time.sleep(0.3)  # packets on their way
    after = tunnel.snapshot(options.interface)
    delta = {name: after[name] - before[name] for name in before if name in after}
    row = {
        "transport": transport, "direction": direction,
        "mbit": end["sum_received"]["bits_per_second"] / 1e6,
        "retransmits": end["sum_sent"].get("retransmits"),
        "client_cpu": None if None in (cpu, cpu_after)
                      else 100 * (cpu_after - cpu) / (options.seconds + 1),
        **delta,
    }
    if "server_tx_packets" in delta:
        sender, receiver = ("server", "client") if "down" == direction else ("client", "server")
        row["path_loss"] = loss_percent(delta[f"{sender}_tx_packets"],
                                        delta[f"{receiver}_rx_packets"])
    return row


def measure_direct(options, kind, direction):
    """The same path outside the tunnel: TCP, or UDP at a fixed rate in bursts of 64."""
    extra = [*DIRECTIONS[direction], "-O", "1"]
    if "direct-tcp" == kind:
        if options.congestion:
            extra += ["-C", options.congestion]
    else:
        extra += ["-u", "-l", "1428", "-b", f"{options.direct_rate}M/64"]
    end = iperf(options.direct, options.port, options.seconds, extra)
    row = {"transport": kind, "direction": direction}
    if "direct-tcp" == kind:
        return {**row, "mbit": end["sum_received"]["bits_per_second"] / 1e6,
                "retransmits": end["sum_sent"].get("retransmits")}
    lost = end["sum"]["lost_percent"]
    return {**row, "mbit": options.direct_rate * (1 - lost / 100), "path_loss": lost}


def show(row, names):
    def text(value):
        if value is None:
            return "-"
        return f"{value:.2f}" if isinstance(value, float) else str(value)
    print("  ".join(f"{name}={text(row[name])}" for name in names if name in row), flush=True)


def tunnel_command(options):
    tunnel = Tunnel(options)
    start = tunnel.status()
    if "RUNNING" != start.get("state"):
        raise RuntimeError(f"the client isn't connected: {start}")
    setting = fields(run([*tunnel.vpnctl, "get", "tunnel.udp_enabled"])).get("udp_enabled")
    if setting not in ("true", "false"):
        raise RuntimeError(f"vpnctl get tunnel.udp_enabled says {setting}")
    rows = []
    transports = options.transports.split(",")
    if options.direct:
        transports += ["direct-tcp", "direct-udp"]
    try:
        for number in range(options.rounds):
            # Every second round runs backwards, so that a link that changes slowly hits both.
            for transport in (transports if 0 == number % 2 else transports[::-1]):
                direct = transport.startswith("direct")
                if not direct:
                    tunnel.use(transport)
                for direction in options.directions.split(","):
                    row = (measure_direct(options, transport, direction) if direct
                           else measure_tunnel(options, tunnel, transport, direction))
                    rows.append(row)
                    show(row, row)
    finally:
        run([*tunnel.vpnctl, "set", "tunnel.udp_enabled", setting])
    print("\nmedian")
    summary = []
    for transport in transports:
        for direction in options.directions.split(","):
            group = [r for r in rows if (transport, direction) == (r["transport"], r["direction"])]
            line = {"transport": transport, "direction": direction}
            for name in ("mbit", "retransmits", "client_cpu", "path_loss", "client_dropped",
                         "server_dropped", "RcvbufErrors", "tun_tx_dropped"):
                values = [r[name] for r in group if r.get(name) is not None]
                if values:
                    line[name] = statistics.median(values)
            line["lowest"] = min(r["mbit"] for r in group)
            line["highest"] = max(r["mbit"] for r in group)
            summary.append(line)
            show(line, line)
    return {"start": start, "rows": rows, "median": summary}


def raw_command(options):
    """UDP without a VPN: evenly spread, and in bursts of 64 datagrams as the server sends them."""
    rows = []
    for direction in options.directions.split(","):
        end = iperf(options.address, options.port, options.seconds,
                    [*DIRECTIONS[direction], "-O", "1"])
        rows.append({"kind": "tcp", "direction": direction,
                     "mbit": end["sum_received"]["bits_per_second"] / 1e6,
                     "retransmits": end["sum_sent"].get("retransmits")})
        show(rows[-1], rows[-1])
        for rate in options.rates.split(","):
            for kind, extra in (("smooth", ["-b", f"{rate}M", "--pacing-timer", "50"]),
                                ("bursts", ["-b", f"{rate}M/64"])):
                end = iperf(options.address, options.port, options.seconds,
                            [*DIRECTIONS[direction], "-u", "-l", "1428", *extra])
                got = end.get("sum_received") or end["sum"]
                rows.append({"kind": kind, "direction": direction, "asked": int(rate),
                             "mbit": got["bits_per_second"] / 1e6 if end.get("sum_received")
                             else got["bits_per_second"] / 1e6 * (1 - got["lost_percent"] / 100),
                             "lost_percent": end["sum"]["lost_percent"],
                             "jitter_ms": end["sum"]["jitter_ms"]})
                show(rows[-1], rows[-1])
    return {"rows": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("what", choices=("tunnel", "raw"))
    parser.add_argument("address", help="where the iperf3 server listens")
    parser.add_argument("--port", type=int, default=5201)
    parser.add_argument("--seconds", type=int, default=5, help="per test")
    parser.add_argument("--directions", default="down,up")
    parser.add_argument("--json", help="write every number to this file")
    parser.add_argument("--rounds", type=int, default=3, help="tunnel only")
    parser.add_argument("--transports", default="udp,tcp", help="tunnel only")
    parser.add_argument("--direct", metavar="ADDRESS",
                        help="tunnel only: the server's public address, where another iperf3 "
                             "listens. Measures the path outside the tunnel in the same turns")
    parser.add_argument("--direct-rate", type=int, default=100, help="for its UDP, Mbit/s")
    parser.add_argument("--congestion", help="tunnel only: bbr or cubic, for the test's own TCP")
    parser.add_argument("--parallel", type=int, default=1, help="tunnel only: TCP connections")
    parser.add_argument("--interface", default="tun0", help="tunnel only")
    parser.add_argument("--vpnctl", default="vpnctl", help="tunnel only: command and arguments")
    parser.add_argument("--server-status", metavar="COMMAND",
                        help="tunnel only: prints `vpnserverctl status`, e.g. through ssh")
    parser.add_argument("--rates", default="100,200,400,700", help="raw only: Mbit/s")
    options = parser.parse_args()
    try:
        result = tunnel_command(options) if "tunnel" == options.what else raw_command(options)
    except RuntimeError as error:
        sys.exit(f"real_link: {error}")
    if options.json:
        pathlib.Path(options.json).write_text(json.dumps(result, indent=1) + "\n")


if __name__ == "__main__":
    main()
