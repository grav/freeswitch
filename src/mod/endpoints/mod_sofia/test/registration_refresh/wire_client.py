import base64
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import socket
import ssl
import struct
import threading
import time
import uuid


USER = "web-00000000-0000-4000-8000-000000000001-00000000-0000-4000-8000-000000000002"
DOMAIN = "test.local"
PASSWORD = "isolated-registration-test"
MODE = os.environ["REGISTRATION_MODE"]
ARTIFACTS = Path(os.environ["REGISTRATION_ARTIFACTS"])
RACE = Path(os.environ["REGISTRATION_FIXTURES"])
OUTPUT_LOCK = threading.Lock()


def record(kind, **fields):
    line = json.dumps(dict(kind=kind, monotonic_ns=time.monotonic_ns(), **fields))
    with OUTPUT_LOCK:
        print(line, flush=True)
        with (ARTIFACTS / "results.jsonl").open("a") as output:
            output.write(line + "\n")


class Esl:
    def __init__(self):
        self.socket = socket.create_connection((os.environ["FS_HOST"], 18021), timeout=5)
        self.reader = self.socket.makefile("rb")
        headers, _ = self.read()
        assert headers["Content-Type"] == "auth/request", headers
        headers, _ = self.request("auth acceptance-token")
        assert headers["Reply-Text"].startswith("+OK"), headers

    def read(self):
        headers = {}
        while True:
            line = self.reader.readline()
            if not line:
                raise EOFError("FreeSWITCH closed ESL")
            if not line.strip():
                break
            key, value = line.decode().strip().split(": ", 1)
            headers[key] = value
        return headers, self.reader.read(int(headers.get("Content-Length", 0))).decode()

    def request(self, command):
        self.socket.sendall((command + "\n\n").encode())
        return self.read()

    def api(self, command):
        _, body = self.request("api " + command)
        return body.strip()

    def close(self):
        self.reader.close()
        self.socket.close()


class Sip:
    def __init__(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        self.socket = context.wrap_socket(
            socket.create_connection((os.environ["FS_HOST"], 17443), timeout=5),
            server_hostname="freeswitch",
        )
        self.reader = self.socket.makefile("rb")
        key = base64.b64encode(os.urandom(16)).decode()
        self.socket.sendall((
            "GET / HTTP/1.1\r\nHost: freeswitch:17443\r\nUpgrade: websocket\r\n"
            "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Protocol: sip\r\n\r\n"
        ).encode())
        assert b" 101 " in self.reader.readline(), "WSS upgrade failed"
        headers = {}
        while (line := self.reader.readline().strip()):
            name, value = line.decode().split(":", 1)
            headers[name.lower()] = value.strip()
        expected = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        assert headers["sec-websocket-accept"] == expected, headers
        assert headers["sec-websocket-protocol"] == "sip", headers
        self.send_lock = threading.Lock()
        self.responses = queue.Queue()
        self.invites = 0
        self.call_id = str(uuid.uuid4())
        self.instance = str(uuid.uuid4())
        self.cseq = 0
        self.worker = threading.Thread(target=self.receive, daemon=True)
        self.worker.start()

    def send(self, text, opcode=1):
        body = text.encode() if isinstance(text, str) else text
        size = len(body)
        header = bytes([0x80 | opcode, 0x80 | (size if size < 126 else 126)])
        if size >= 126:
            header += struct.pack("!H", size)
        mask = os.urandom(4)
        masked = bytes(value ^ mask[index % 4] for index, value in enumerate(body))
        with self.send_lock:
            self.socket.sendall(header + mask + masked)

    def receive(self):
        try:
            while True:
                head = self.reader.read(2)
                if len(head) != 2:
                    raise EOFError("WSS closed")
                opcode, size = head[0] & 15, head[1] & 127
                assert head[0] & 0x80 and not head[1] & 0x80, "Unsupported WSS fragmentation/masking"
                if size == 126:
                    size = struct.unpack("!H", self.reader.read(2))[0]
                elif size == 127:
                    size = struct.unpack("!Q", self.reader.read(8))[0]
                body = self.reader.read(size)
                if opcode == 9:
                    self.send(body, opcode=10)
                    continue
                if opcode == 8:
                    raise EOFError("WSS close frame")
                if opcode not in (1, 2) or not body.strip():
                    continue
                text = body.decode()
                first, *lines = text.split("\r\n")
                headers = {}
                for line in lines:
                    if not line:
                        break
                    name, value = line.split(":", 1)
                    headers.setdefault(name.lower(), []).append(value.strip())
                record("sip", first=first, cseq=headers.get("cseq"), call_id=headers.get("call-id"))
                if first.startswith("INVITE "):
                    self.invites += 1
                    reply = "SIP/2.0 486 Busy Here\r\n"
                    for name in ("via", "from", "to", "call-id", "cseq"):
                        for value in headers[name]:
                            if name == "to" and ";tag=" not in value:
                                value += ";tag=isolated-receiver"
                            reply += f"{name}: {value}\r\n"
                    self.send(reply + "Content-Length: 0\r\n\r\n")
                elif first.startswith("SIP/2.0 "):
                    self.responses.put((int(first.split()[1]), headers))
        except BaseException as error:
            self.responses.put(error)

    def register_request(self, authorization=""):
        self.cseq += 1
        record("registration_sent", cseq=self.cseq, call_id=self.call_id)
        self.send(
            f"REGISTER sip:{DOMAIN} SIP/2.0\r\n"
            f"Via: SIP/2.0/WSS isolated.invalid;branch=z9hG4bK{uuid.uuid4().hex}\r\n"
            f"From: <sip:{USER}@{DOMAIN}>;tag=stable-client\r\nTo: <sip:{USER}@{DOMAIN}>\r\n"
            f"Call-ID: {self.call_id}\r\nCSeq: {self.cseq} REGISTER\r\nMax-Forwards: 70\r\n"
            f'Contact: <sip:stable@isolated.invalid;transport=ws>;reg-id=1;+sip.instance="<urn:uuid:{self.instance}>"\r\n'
            f"Expires: 600\r\nUser-Agent: phoneinc-registration-repro\r\n{authorization}Content-Length: 0\r\n\r\n"
        )
        while True:
            response = self.responses.get(timeout=5)
            if isinstance(response, BaseException):
                raise response
            status, headers = response
            if headers["cseq"] == [f"{self.cseq} REGISTER"] and status >= 200:
                return status, headers

    def register(self):
        status, headers = self.register_request()
        assert status == 401, (status, headers)
        challenge = dict((key.lower(), quoted or bare) for key, quoted, bare in re.findall(
            r'(\w+)=(?:"([^"]*)"|([^,\s]+))', headers["www-authenticate"][0]
        ))
        assert challenge.get("algorithm", "MD5").upper() == "MD5", challenge
        assert "auth" in challenge.get("qop", "").split(","), challenge
        md5 = lambda value: hashlib.md5(value.encode()).hexdigest()
        cnonce = uuid.uuid4().hex
        ha1 = md5(f"{USER}:{challenge['realm']}:{PASSWORD}")
        ha2 = md5(f"REGISTER:sip:{DOMAIN}")
        digest = md5(f"{ha1}:{challenge['nonce']}:00000001:{cnonce}:auth:{ha2}")
        authorization = (
            f'Authorization: Digest username="{USER}", realm="{challenge["realm"]}", '
            f'nonce="{challenge["nonce"]}", uri="sip:{DOMAIN}", response="{digest}", '
            f'algorithm=MD5, qop=auth, nc=00000001, cnonce="{cnonce}"\r\n'
        )
        status, _ = self.register_request(authorization)
        assert status == 200, status
        record("registration_accepted", cseq=self.cseq, call_id=self.call_id)

    def close(self):
        self.socket.shutdown(socket.SHUT_RDWR)
        self.worker.join(timeout=5)
        self.reader.close()
        self.socket.close()


def contact(esl):
    return esl.api(f"sofia_contact {USER}@{DOMAIN}")


def originate(esl, sip, phase, missing=False):
    before = sip.invites
    result = esl.api(f"originate {{originate_timeout=2}}user/{USER}@{DOMAIN} &park()")
    invites = sip.invites - before
    record("originate", phase=phase, result=result, invites=invites)
    if missing is None:
        assert result in ("-ERR USER_NOT_REGISTERED", "-ERR USER_BUSY"), result
        missing = result == "-ERR USER_NOT_REGISTERED"
    if missing:
        assert result == "-ERR USER_NOT_REGISTERED", result
        assert invites == 0, invites
    else:
        assert result == "-ERR USER_BUSY", result
        assert invites == 1, invites
    return result


def run():
    esl = Esl()
    sip = None
    probe_esl = None
    try:
        record("start", mode=MODE, version=esl.api("version"), user=USER,
               profile=esl.api("sofia status profile test"))
        sip = Sip()
        sip.register()
        initial = contact(esl)
        assert initial.startswith("sofia/test/"), initial
        record("contact", phase="before", value=initial)
        originate(esl, sip, "before")
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            if MODE == "forced":
                probe_esl = Esl()
                (RACE / "arm").touch()
                refresh = pool.submit(sip.register)
                try:
                    deadline = time.monotonic() + 4
                    while not (RACE / "entered").exists():
                        if refresh.done():
                            refresh.result()
                            raise AssertionError("Refresh completed without reaching the native pause hook")
                        assert time.monotonic() < deadline, "Native pause hook was not reached"
                        time.sleep(0.001)
                    record("native_pause_entered")
                    lookup = pool.submit(contact, esl)
                    dial = pool.submit(originate, probe_esl, sip, "paused_native_refresh", missing=None)
                    completed, _ = concurrent.futures.wait([lookup, dial], timeout=0.5)
                    record("paused_probes_completed", count=len(completed))
                finally:
                    (RACE / "release").touch()
                    record("native_pause_released")
                refresh.result(timeout=5)
                during = lookup.result(timeout=5)
                dial_result = dial.result(timeout=5)
                record("refresh_reachability", contact=during, expected_contact=initial,
                       originate_result=dial_result)
                assert not (RACE / "pause-expired").exists(), "Native pause expired rather than being released"
            else:
                lookups = gaps = originate_gaps = 0
                for trial in range(20):
                    refresh = pool.submit(sip.register)
                    result = originate(esl, sip, f"natural_overlap_{trial}", missing=None)
                    originate_gaps += result == "-ERR USER_NOT_REGISTERED"
                    while not refresh.done():
                        value = contact(esl)
                        lookups += 1
                        if value == "error/user_not_registered":
                            gaps += 1
                            record("natural_lookup_gap", trial=trial)
                        else:
                            assert value.startswith("sofia/test/"), value
                    refresh.result()
                record("natural_overlap", refreshes=20, lookups=lookups, gaps=gaps,
                       originate_gaps=originate_gaps)
        final = contact(esl)
        record("contact", phase="after", value=final)
        assert final == initial, (initial, final)
        originate(esl, sip, "after")
        if MODE == "forced":
            assert during == initial, f"Existing registration became unreachable during refresh: {during}"
            assert dial_result == "-ERR USER_BUSY", f"Refresh prevented delivery of the INVITE: {dial_result}"
        record("passed", mode=MODE, forced_interleaving=MODE == "forced")
    finally:
        (RACE / "release").touch()
        if probe_esl:
            probe_esl.close()
        if sip:
            sip.close()
        esl.close()


if __name__ == "__main__":
    run()
