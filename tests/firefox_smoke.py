"""Exercise the packaged XPI and DLL in a disposable Firefox profile on Windows.

Only the manifest path returned by the registry lookup is supplied in-process.
Firefox parses the real manifest, loads the DLL, and validates the live site.
No installation. Requires network access to the HTTPS test site.
"""
import base64
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import zipfile

ROOT = Path(__file__).resolve().parents[1]
FIREFOX = Path(os.environ["ProgramFiles"]) / "Mozilla Firefox/firefox.exe"
HOST = "online.sberbank.ru"
URL = f"https://{HOST}/robots.txt"
ADDON = "ru-tls-switch@firefox-switcher.local"


class Browser:
    def __init__(self, directory, profile):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        prefs = {
            "marionette.port": port, "browser.shell.checkDefaultBrowser": False,
            "browser.startup.page": 0, "browser.aboutwelcome.enabled": False,
            "browser.startup.homepage_override.mstone": "ignore",
            "datareporting.policy.dataSubmissionEnabled": False,
        }
        (profile / "user.js").write_text("".join(
            f"user_pref({json.dumps(k)}, {json.dumps(v)});\n" for k, v in prefs.items()))
        self.log = (directory / "firefox.log").open("ab")
        self.proc = subprocess.Popen([FIREFOX, "-no-update", "-wait-for-browser", "-headless", "-no-remote", "-profile", profile,
            "-marionette", "-remote-allow-system-access", "about:blank"],
            stdout=self.log, stderr=self.log,
            env={**os.environ, "MOZ_CRASHREPORTER_DISABLE": "1", "MOZ_REMOTE_ALLOW_SYSTEM_ACCESS": "1"})
        try:
            end = time.monotonic() + 45
            while time.monotonic() < end:
                if self.proc.poll() is not None:
                    log = (directory / "firefox.log").read_text(encoding="utf-8", errors="replace")
                    raise RuntimeError(f"Firefox exited during startup ({self.proc.returncode}): {log[-1500:]}")
                try:
                    self.socket = socket.create_connection(("127.0.0.1", port), timeout=0.5)
                    break
                except OSError:
                    time.sleep(0.15)
            else:
                raise TimeoutError("Marionette did not start")
            self.socket.settimeout(55)
            self.stream = self.socket.makefile("rwb", buffering=0)
            self.sequence = 0
            self.receive()
            caps = self.call("WebDriver:NewSession", capabilities={"alwaysMatch": {
                "acceptInsecureCerts": False, "timeouts": {"pageLoad": 25000}}})
            assert caps["capabilities"]["acceptInsecureCerts"] is False
            print("Firefox", caps["capabilities"]["browserVersion"], flush=True)
        except BaseException:
            self.close()
            raise

    def receive(self):
        length = bytearray()
        while True:
            char = self.stream.read(1)
            if char == b":":
                break
            if not char:
                raise EOFError("Marionette disconnected")
            length.extend(char)
        remaining = int(length)
        data = bytearray()
        while len(data) < remaining:
            part = self.stream.read(remaining - len(data))
            if not part:
                raise EOFError("Truncated Marionette response")
            data.extend(part)
        return json.loads(data)

    def call(self, name, **parameters):
        self.sequence += 1
        message = json.dumps([0, self.sequence, name, parameters]).encode()
        self.socket.sendall(str(len(message)).encode() + b":" + message)
        _, seq, error, result = self.receive()
        assert seq == self.sequence
        if error:
            raise RuntimeError(error["error"] + " " + error["message"])
        return result

    def js(self, script, *args, async_=False):
        cmd = "WebDriver:ExecuteAsyncScript" if async_ else "WebDriver:ExecuteScript"
        return self.call(cmd, script=script, args=args, newSandbox=True)["value"]

    def context(self, name):
        self.call("Marionette:SetContext", value=name)

    def close(self):
        if self.proc.poll() is None:
            try:
                self.call("Marionette:Quit", flags=["eAttemptQuit"])
                self.proc.wait(timeout=15)
            except (AttributeError, OSError, RuntimeError, EOFError, subprocess.TimeoutExpired):
                self.proc.terminate()
                self.proc.wait(timeout=10)
        for name in ("stream", "socket", "log"):
            if hasattr(self, name):
                getattr(self, name).close()


def install(browser, kit):
    manifest = kit / "ru_ca_files.json"
    if not manifest.is_file():
        manifest = kit / "ru_ca_switch.json"  # Earlier releases
    browser.context("chrome")
    browser.js(r"""
        const {WindowsRegistry} = ChromeUtils.importESModule("resource://gre/modules/WindowsRegistry.sys.mjs");
        const original = WindowsRegistry.readRegKey;
        const [manifest, moduleName] = arguments;
        WindowsRegistry.readRegKey = function(root, key, ...args) {
          if (root === Ci.nsIWindowsRegKey.ROOT_KEY_CURRENT_USER &&
              key === "Software\\Mozilla\\PKCS11Modules\\" + moduleName) return manifest;
          if (key === "Software\\Mozilla\\PKCS11Modules\\ru_ca_switch") return undefined;
          return original.call(this, root, key, ...args);
        };""", str(manifest), manifest.stem)
    result = browser.call("Addon:Install", path=str(kit / "firefox-switcher.xpi"), temporary=True)
    assert result["value"] == ADDON
    popup = browser.js("return WebExtensionPolicy.getByID(arguments[0]).getURL('popup.html')", ADDON)
    browser.context("content")
    return popup


def popup_state(browser, popup, toggle=False):
    browser.call("WebDriver:Navigate", url=popup)
    def wait_button():
        end = time.monotonic() + 8
        while time.monotonic() < end:
            ready = browser.js("return document.querySelector('#toggle')?.disabled === false")
            if ready:
                return browser.js("return document.querySelector('#state').textContent")
            time.sleep(0.05)
        raise TimeoutError("Extension popup did not finish")
    state = wait_button()
    if toggle:
        browser.js("document.querySelector('#toggle').click()")
        state = wait_button()
    if state not in ("Модуль включён", "Модуль выключен"):
        raise RuntimeError(browser.js("return document.querySelector('#detail').textContent"))
    return state


def visit(browser):
    try:
        browser.call("WebDriver:Navigate", url=URL + "?switcher=" + str(time.time_ns()))
    except RuntimeError as exc:
        if "insecure certificate" not in str(exc):
            raise
    uri = browser.js("return document.documentURI")
    print("Navigation:", uri[:100], flush=True)
    return uri


def verify(browser, cert, host=HOST, after_expiry=False):
    browser.context("chrome")
    try:
        return browser.js("""
          const [cert, hostname, afterExpiry, done] = arguments;
          const db = Cc["@mozilla.org/security/x509certdb;1"].getService(Ci.nsIX509CertDB);
          const leaf = db.constructX509FromBase64(cert);
          const when = afterExpiry ? Math.floor(leaf.validity.notAfter / 1e6) + 1 : Math.floor(Date.now()/1000);
          db.asyncVerifyCertAtTime(leaf, Ci.nsIX509CertDB.verifyUsageTLSServer, 0, hostname,
              when, [], (code, chain) => done({code,
                root: chain.length ? chain.at(-1).sha256Fingerprint.replaceAll(":", "").toLowerCase() : null}));
        """, cert, host, after_expiry, async_=True)
    finally:
        browser.context("content")


def main():
    version = json.loads((ROOT / "extension/manifest.json").read_text(encoding="utf-8"))["version"]
    release = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "dist" / version
    if release.is_dir() and (release / "ru_ca_list.dll").is_file():
        from current_release import main as current
        return current(release.parent / f"Firefox-Certificate-Switcher-{release.name}-win-x64.zip")
    if release.is_file():
        with zipfile.ZipFile(release) as check:
            modern = "ru_ca_list.dll" in check.namelist()
        if modern:
            from current_release import main as current
            return current(release)
    # Obtain public test input only. All trust assertions below use Firefox.
    with socket.create_connection((HOST, 443), timeout=10) as raw:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with context.wrap_socket(raw, server_hostname=HOST) as sock:
            cert = base64.b64encode(sock.getpeercert(True)).decode()
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        profile = directory / "profile"
        profile.mkdir()
        if (release / "ru_ca_files.json").is_file() or (release / "ru_ca_switch.json").is_file():
            kit = release
        elif release.is_dir():  # Historical 0.2.0 package
            kit = directory
            subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                            ROOT / "tests/stage_modules.ps1", release / "Firefox-Certificate-Setup-x64.exe",
                            directory], check=True)
            shutil.copyfile(release / "firefox-switcher.xpi", directory / "firefox-switcher.xpi")
        else:
            kit = directory / "Комплект Firefox"
            with zipfile.ZipFile(release) as package:
                package.extractall(kit)
        b = Browser(directory, profile)
        try:
            popup = install(b, kit)
            assert popup_state(b, popup) == "Модуль выключен"
            assert visit(b).startswith("about:certerror")
            baseline = verify(b, cert)
            print("OFF:", baseline, flush=True)
            assert baseline["code"] != 0
            assert popup_state(b, popup, toggle=True) == "Модуль включён"
            uri = visit(b)
            enabled = verify(b, cert)
            print("ON:", enabled, flush=True)
            assert uri.startswith(f"https://{HOST}/")
            assert enabled == {"code": 0, "root": "d26d2d0231b7c39f92cc738512ba54103519e4405d68b5bd703e9788ca8ecf31"}
            wrong_host = verify(b, cert, "wrong-host.invalid")
            future = verify(b, cert, after_expiry=True)
            print("Wrong hostname:", wrong_host["code"], "Future date:", future["code"], flush=True)
            assert wrong_host["code"] == -12276  # SSL_ERROR_BAD_CERT_DOMAIN
            assert future["code"] == -8181  # SEC_ERROR_EXPIRED_CERTIFICATE
            assert popup_state(b, popup, toggle=True) == "Модуль выключен"
            disabled = verify(b, cert)
            print("OFF again:", disabled, flush=True)
            assert disabled["code"] != 0
            visit(b)  # Report what happens to an already established connection.
        finally:
            b.close()
        b = Browser(directory, profile)
        try:
            assert visit(b).startswith("about:certerror")
        finally:
            b.close()
        print("PASS", flush=True)


if __name__ == "__main__":
    main()
