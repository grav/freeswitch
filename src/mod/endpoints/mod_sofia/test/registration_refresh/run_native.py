import argparse
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from xml.sax.saxutils import escape


ROOT = Path(__file__).resolve().parent
PORTS = (16060, 17443, 18021)


def require_available_ports():
    for port in PORTS:
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM) if port == 16060 else (socket.SOCK_STREAM,):
            with socket.socket(socket.AF_INET, kind) as connection:
                if kind == socket.SOCK_STREAM:
                    connection.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                connection.bind(("127.0.0.1", port))


def wait_for_listeners(process):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"FreeSWITCH exited before readiness: {process.returncode}")
        try:
            for port in (18021, 17443):
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    pass
            return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError("Isolated FreeSWITCH listeners did not become ready")


def stop(process):
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=5)
    except ProcessLookupError:
        process.wait(timeout=5)


def preload(binary, hook):
    libraries = subprocess.run(["ldd", binary], capture_output=True, text=True, timeout=10, check=True).stdout
    runtimes = re.findall(r"^\s*(?:libasan\.so\S*|libclang_rt\.asan\S*)\s+=>\s+(/\S+)", libraries, re.MULTILINE)
    return ":".join([*runtimes, *filter(None, [os.environ.get("LD_PRELOAD"), str(hook)])])


def run_mode(binary, mode, output):
    output.mkdir()
    require_available_ports()
    with tempfile.TemporaryDirectory(prefix="freeswitch-registration-fixtures-") as temporary:
        work = Path(temporary)
        for directory in ("conf", "db", "run", "certs"):
            (work / directory).mkdir()
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=freeswitch",
            "-keyout", str(work / "certs/key.pem"), "-out", str(work / "certs/cert.pem"),
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=20)
        pem = work / "certs/wss.pem"
        pem.write_bytes((work / "certs/key.pem").read_bytes() + (work / "certs/cert.pem").read_bytes())
        pem.chmod(0o600)
        configuration = (ROOT / "freeswitch.xml").read_text()
        configuration = configuration.replace("@CERT_DIR@", escape(str(work / "certs"), {'"': '&quot;'}))
        configuration = configuration.replace("@LOG_FILE@", escape(str(output / "freeswitch.log"), {'"': '&quot;'}))
        (work / "conf/freeswitch.xml").write_text(configuration)
        environment = os.environ.copy()
        if mode == "forced":
            hook_source = work / "pause_registration.c"
            prefix = json.dumps(str(work) + "/")[1:-1]
            hook_source.write_text((ROOT / "pause_registration.c").read_text().replace('"/race/', '"' + prefix))
            hook = work / "pause_registration.so"
            subprocess.run([
                *shlex.split(os.environ.get("CC", "cc")), "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror",
                "-o", str(hook), str(hook_source), "-ldl", "-pthread",
            ], check=True, timeout=20)
            environment["LD_PRELOAD"] = preload(binary, hook)
        command = [binary, "-nonat", "-nf", "-nc", "-conf", str(work / "conf"),
                   "-db", str(work / "db"), "-run", str(work / "run"), "-log", str(output)]
        with (output / "console.log").open("wb") as console:
            process = subprocess.Popen(command, env=environment, stdin=subprocess.DEVNULL,
                                       stdout=console, stderr=subprocess.STDOUT, start_new_session=True)
            try:
                wait_for_listeners(process)
                client_environment = {
                    **os.environ, "FS_HOST": "127.0.0.1", "REGISTRATION_MODE": mode,
                    "REGISTRATION_FIXTURES": str(work), "REGISTRATION_ARTIFACTS": str(output),
                }
                with (output / "client.log").open("wb") as client_log:
                    subprocess.run([sys.executable, "-B", str(ROOT / "wire_client.py")],
                                   env=client_environment, stdout=client_log, stderr=subprocess.STDOUT,
                                   timeout=60, check=True)
            finally:
                (work / "release").touch()
                stop(process)
        if process.returncode != 0:
            raise AssertionError(f"FreeSWITCH exited with status {process.returncode}")
        records = [json.loads(line) for line in (output / "results.jsonl").read_text().splitlines()]
        if not any(row.get("kind") == "passed" and row.get("mode") == mode for row in records):
            raise AssertionError(f"Missing successful {mode} wire result")
        print(f"{mode}: passed; logs: {output}", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--freeswitch", default=os.environ.get("FREESWITCH_BIN"))
    parser.add_argument("--mode", choices=("native", "forced", "both"), default="both")
    parser.add_argument("--output-dir", type=Path)
    arguments = parser.parse_args()
    binary = arguments.freeswitch or shutil.which("freeswitch") or "/usr/local/freeswitch/bin/freeswitch"
    binary = shutil.which(binary)
    if not binary:
        parser.error("A built and installed FreeSWITCH is required; set FREESWITCH_BIN or --freeswitch")
    output = arguments.output_dir or Path(tempfile.mkdtemp(prefix="freeswitch-registration-results-"))
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    print(f"Registration refresh wire artifacts: {output}", flush=True)
    for mode in ("native", "forced") if arguments.mode == "both" else (arguments.mode,):
        try:
            run_mode(binary, mode, output / mode)
        except BaseException:
            for name in ("client.log", "console.log", "freeswitch.log", "results.jsonl"):
                path = output / mode / name
                if path.exists():
                    print(f"\n{name}:\n{path.read_bytes()[-16384:].decode(errors='replace')}", flush=True)
            raise


if __name__ == "__main__":
    main()
