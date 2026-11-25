"""Exercise the released external certificates and click-through setup, in a disposable Firefox."""
import codecs
from pathlib import Path
import ssl
import sys
import tempfile
import time
import zipfile

from firefox_smoke import Browser, ROOT, install, popup_state


def check_setup(browser, kit, directory):
    downloads = directory / "downloads"
    downloads.mkdir()
    browser.context("chrome")
    browser.js("""
        Services.prefs.setIntPref('browser.download.folderList', 2);
        Services.prefs.setStringPref('browser.download.dir', arguments[0]);
        Services.prefs.setBoolPref('browser.download.useDownloadDir', true);
        Services.prefs.setBoolPref('browser.download.always_ask_before_handling_new_types', false);
    """, str(downloads))
    browser.context("content")
    browser.call("WebDriver:Navigate", url=(kit / "START.html").as_uri())
    display = browser.js("return document.querySelector('#record').textContent")
    escaped = str(kit / "ru_ca_files.json").replace("\\", "\\\\")
    expected = ('Windows Registry Editor Version 5.00\r\n\r\n'
                '[HKEY_CURRENT_USER\\Software\\Mozilla\\PKCS11Modules\\ru_ca_files]\r\n'
                f'@="{escaped}"\r\n')
    assert display == expected, display
    browser.js("document.querySelector('#download').click()")
    target = downloads / "Firefox-folder.reg"
    end = time.monotonic() + 10
    while time.monotonic() < end:
        if target.exists() and target.read_bytes() == codecs.BOM_UTF16_LE + expected.encode("utf-16-le"):
            return
        time.sleep(0.1)
    raise AssertionError("The downloaded Windows registry file did not match the visible entry.")


def check_missing_or_modified(browser, popup, cert, replacement):
    original = cert.read_bytes()
    if replacement is None:
        cert.unlink()
    else:
        cert.write_bytes(replacement)
    try:
        assert popup_state(browser, popup) == "Модуль выключен"
        browser.js("document.querySelector('#toggle').click()")
        end = time.monotonic() + 6
        while time.monotonic() < end:
            failed = browser.js("""return document.querySelector('#state').textContent === 'Состояние неизвестно'
                && document.querySelector('#toggle').disabled === false""")
            if failed:
                break
            time.sleep(0.05)
        assert failed, cert.name
        assert popup_state(browser, popup) == "Модуль выключен"
    finally:
        cert.write_bytes(original)


def main():
    bundle = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else (
        ROOT / "dist/Firefox-Certificate-Switcher-0.4.0-win-x64.zip")
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        kit = directory / "Папка #1 с пробелами"
        profile = directory / "profile"
        profile.mkdir()
        with zipfile.ZipFile(bundle) as archive:
            archive.extractall(kit)
        certs = sorted(kit.glob("*.crt"))
        assert len(certs) == 3
        with zipfile.ZipFile(kit / "firefox-switcher.xpi") as xpi:
            executable = [(kit / "ru_ca_files.dll").read_bytes()] + [xpi.read(n) for n in xpi.namelist()]
        for cert in certs:
            pem = cert.read_bytes()
            der = ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))
            assert all(der not in data and pem not in data for data in executable)
        browser = Browser(directory, profile)
        try:
            check_setup(browser, kit, directory)
            print("PASS local setup page: visible registry entry and downloaded file", flush=True)
            popup = install(browser, kit)
            for i, cert in enumerate(certs):
                check_missing_or_modified(browser, popup, cert, None)
                check_missing_or_modified(browser, popup, cert, cert.read_bytes() + b"\n")
                check_missing_or_modified(browser, popup, cert, certs[(i + 1) % len(certs)].read_bytes())
                print("PASS missing, edited and swapped:", cert.name, flush=True)
            assert popup_state(browser, popup, toggle=True) == "Модуль включён"
            assert popup_state(browser, popup, toggle=True) == "Модуль выключен"
            print("PASS originals restored: switch works again", flush=True)
        finally:
            browser.close()


if __name__ == "__main__":
    main()
