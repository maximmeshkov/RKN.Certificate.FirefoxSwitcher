"""Exercise the packaged settings and a single trust switch in an isolated Firefox on Windows."""
import base64
import json
import os
import socket
import ssl
import sys
import tempfile
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from firefox_smoke import ADDON, ROOT, Browser, popup_state, verify

HOSTS = {"sso.compel.ru": "/auth/realms/compel/.well-known/openid-configuration",
         "online.sberbank.ru": "/robots.txt"}
ELEMENT = "element-6066-11e4-a52e-4f735466cecf"
ACTION = '.webextension-browser-action[data-extensionid="'+ADDON+'"]'


def toolbar_click(b):
    b.context("chrome")
    element=b.call("WebDriver:FindElement",using="css selector",value=ACTION)["value"][ELEMENT]
    b.call("WebDriver:ElementClick",id=element)


def switch(b,popup,on):
    if popup:
        assert popup_state(b,popup,True)==("Модуль включён" if on else "Модуль выключен")
        return
    b.context("chrome")
    selected="Services.wm.getMostRecentWindow('navigator:browser').gBrowser.selectedTab.linkedPanel"
    before=b.js("return "+selected)
    toolbar_click(b)
    button="document.querySelector("+json.dumps(ACTION)+")"
    title="Сертификаты HTTPS · "+("включены" if on else "выключены")
    wait(b,button+".getAttribute('tooltiptext')==="+json.dumps(title))
    assert b.js("return "+selected)==before
    b.context("content")


def select_settings(b,url):
    b.context("chrome")
    wait(b,"Services.wm.getMostRecentWindow('navigator:browser').gBrowser.selectedBrowser.currentURI.spec.startsWith("+json.dumps(url)+")")
    b.context("content")
    for handle in b.call("WebDriver:GetWindowHandles"):
        b.call("WebDriver:SwitchToWindow",handle=handle)
        if b.js("return location.href").startswith(url):
            return
    raise AssertionError("Settings tab did not open")


def open_settings_menu(b):
    b.context("chrome")
    element=b.call("WebDriver:FindElement",using="css selector",value=ACTION)["value"]
    b.call("WebDriver:PerformActions",actions=[{"type":"pointer","id":"mouse","parameters":{"pointerType":"mouse"},
        "actions":[{"type":"pointerMove","x":0,"y":0,"origin":element},
                   {"type":"pointerDown","button":2},{"type":"pointerUp","button":2}]}])
    selector='menupopup[hasbeenopened="true"] menuitem[label="Сертификаты на компьютере…"]'
    wait(b,"document.querySelector("+json.dumps(selector)+")")
    item=b.call("WebDriver:FindElement",using="css selector",value=selector)["value"][ELEMENT]
    b.call("WebDriver:ElementClick",id=item)

def wait(b, expr, timeout=15):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if b.js("return " + expr):
            return
        time.sleep(.1)
    raise AssertionError(b.js("return document.body.innerText.slice(0,1800)"))


def select_file(b, selector, path):
    node = b.call("WebDriver:FindElement", using="css selector", value=selector)["value"][ELEMENT]
    b.call("WebDriver:ElementSendKeys", id=node, text=str(path))


def navigate(b, url):
    try:
        b.call("WebDriver:Navigate", url=url)
    except RuntimeError as e:
        if "insecure certificate" not in str(e):
            raise
    return b.js("return document.documentURI.split('?')[0]")


def leaf(host):
    with socket.create_connection((host,443), timeout=10) as raw:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname=False
        ctx.verify_mode=ssl.CERT_NONE  # obtain the public input only; Firefox performs each trust assertion
        with ctx.wrap_socket(raw,server_hostname=host) as stream:
            return [base64.b64encode(c).decode() for c in stream.get_unverified_chain()]


def local_fixture(directory):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    now = datetime.now(timezone.utc)
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Local test CA")])
    key = ec.generate_private_key(ec.SECP256R1())
    def builder(subject, public):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(public)
                .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(days=1))
                .not_valid_after(now+timedelta(days=10)))
    ca = builder(issuer,key.public_key()).add_extension(x509.BasicConstraints(True,0),True).sign(key,hashes.SHA256())
    server = (builder(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"local.test")]),
                      ec.generate_private_key(ec.SECP256R1()).public_key())
              .add_extension(x509.BasicConstraints(False,None),True)
              .add_extension(x509.SubjectAlternativeName([x509.DNSName("local.test")]),False)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),False).sign(key,hashes.SHA256()))
    path=directory/"Локальный корень.cer"
    path.write_bytes(ca.public_bytes(serialization.Encoding.DER))
    return path,base64.b64encode(server.public_bytes(serialization.Encoding.DER)).decode()


def folder_release(package, certs, installed_folder=None):
    """Only substitute the per-user registry lookup in this disposable browser."""
    import shutil
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        profile=d/"profile";profile.mkdir()
        downloads=d/"downloads";downloads.mkdir()
        kit=installed_folder or d/"кит";kit.mkdir(exist_ok=True)
        if not installed_folder:
            with zipfile.ZipFile(package) as z: z.extractall(kit)
        b=Browser(d,profile)
        try:
            b.context("chrome")
            b.js(r"""const [manifest,downloads]=arguments;
                Services.prefs.setIntPref('browser.download.folderList',2);
                Services.prefs.setStringPref('browser.download.dir',downloads);
                const {WindowsRegistry}=ChromeUtils.importESModule("resource://gre/modules/WindowsRegistry.sys.mjs");
                const read=WindowsRegistry.readRegKey;
                WindowsRegistry.readRegKey=function(root,path,...rest){
                    if(path.includes("PKCS11Modules")) return (root===Ci.nsIWindowsRegKey.ROOT_KEY_CURRENT_USER &&
                        path.endsWith("\\ru_ca_folder")) ? manifest : undefined;
                    return read.call(this,root,path,...rest);
                };""",str(kit/"ru_ca_folder.json"),str(downloads))
            for chain in certs.values():
                for intermediate in chain[1:-1]:
                    b.js("""Cc["@mozilla.org/security/x509certdb;1"].getService(Ci.nsIX509CertDB)
                         .addCertFromBase64(arguments[0],",,");""",intermediate)
            assert b.call("Addon:Install",path=str(kit/"firefox-switcher.xpi"),temporary=True)["value"]==ADDON
            manage=b.js("return WebExtensionPolicy.getByID(arguments[0]).getURL('manage.html')",ADDON)
            b.context("content")
            for host,path in HOSTS.items():
                assert navigate(b,"https://"+host+path).startswith("about:certerror")
            generated,server=local_fixture(d)
            if not installed_folder:
                (kit/"old").mkdir();shutil.copy(generated,kit/"old"/generated.name)
                (kit/"site.cer").write_bytes(base64.b64decode(server))
                (kit/"unreadable.crt").write_bytes(b"not an X509 certificate")
            switch(b,None,True)
            for host,path in HOSTS.items():
                assert navigate(b,"https://"+host+path).startswith("https://"+host+"/")
                assert verify(b,certs[host][0],host)["code"]==0
                print(host,"HTTP",b.js("return performance.getEntriesByType('navigation')[0].responseStatus"),flush=True)
            assert verify(b,server,"local.test")["code"]!=0
            open_settings_menu(b);select_settings(b,manage)
            wait(b,"document.querySelector('#folder').textContent==="+json.dumps(str(kit)))
            print("Firefox GUI reports actual DLL folder:",kit,flush=True)
            switch(b,None,False)
            for host in HOSTS: assert verify(b,certs[host][0],host)["code"]==-8179
            if not installed_folder:
                # A file in the root takes effect without entering the settings UI.
                target=kit/"Мой корень.CER"
                shutil.copy(generated,target)
                switch(b,None,True)
                assert verify(b,server,"local.test")["code"]==0
                navigate(b,(kit/"Сертификаты.html").as_uri())
                assert b.js("return document.querySelector('#directory').href")==kit.as_uri()+"/"
                navigate(b,kit.as_uri()+"/")
                assert b.js("return [...document.links].some(a=>a.href===arguments[0])",target.as_uri())
                target.unlink()  # removal is allowed even while a session still has the certificate
                switch(b,None,False);switch(b,None,True)
                assert verify(b,server,"local.test")["code"]!=0
                switch(b,None,False)
                pem=kit/"my-root.pem"
                pem.write_text(ssl.DER_cert_to_PEM_cert(generated.read_bytes()),encoding="ascii")
                switch(b,None,True)
                assert verify(b,server,"local.test")["code"]==0
                switch(b,None,False);pem.unlink()
                pinned=kit/"ecdsa-a1.crt";original=pinned.read_bytes()
                pinned.write_bytes(original+b"\n")
                toolbar_click(b);select_settings(b,manage)
                wait(b,"document.querySelector('#notice').textContent.includes('Не удалось переключить')")
                assert verify(b,certs["sso.compel.ru"][0],"sso.compel.ru")["code"]!=0
                pinned.write_bytes(original)
                print("PASS adjacent CA add/remove, no nested trust, pinned-file integrity",flush=True)
            navigate(b,(kit/"Сертификаты.html").as_uri())
            assert b.js("return document.querySelector('#official li:last-child a').href")==(kit/"ecdsa-a1.crt").as_uri()
            assert not list(downloads.iterdir())
            print("PASS disk links, single click, empty Downloads",flush=True)
        finally:
            b.close()


def main(bundle=None):
    version=json.loads((ROOT/"extension/manifest.json").read_text(encoding="utf8"))["version"]
    package = bundle or (Path(sys.argv[1]) if len(sys.argv)>1 else ROOT/f"dist/Firefox-Certificate-Switcher-{version}-win-x64.zip")
    certs={host:leaf(host) for host in HOSTS}
    with zipfile.ZipFile(package) as z:
        if "ru_ca_folder.json" in z.namelist():
            return folder_release(package,certs)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp); profile=d/"profile"; profile.mkdir()
        downloads=d/"downloads"; downloads.mkdir()
        kit=d/"Комплект Firefox"; kit.mkdir()
        with zipfile.ZipFile(package) as z: z.extractall(kit)
        b=Browser(d,profile)
        try:
            b.context("chrome")
            # For standalone NSS checks, supply exactly the intermediates sent on the wire.
            # No root or trust flag is imported, and this profile is discarded.
            for chain in certs.values():
                for intermediate in chain[1:-1]:
                    b.js("""Cc["@mozilla.org/security/x509certdb;1"].getService(Ci.nsIX509CertDB)
                            .addCertFromBase64(arguments[0], ",,");""", intermediate)
            b.js("""Services.prefs.setIntPref('browser.download.folderList',2);
                Services.prefs.setStringPref('browser.download.dir',arguments[0]);
                Services.prefs.setBoolPref('browser.download.useDownloadDir',true);
                const {WindowsRegistry}=ChromeUtils.importESModule("resource://gre/modules/WindowsRegistry.sys.mjs");
                const old=WindowsRegistry.readRegKey;
                const win=Services.wm.getMostRecentWindow("navigator:browser");
                WindowsRegistry.readRegKey=function(root,path,...rest) {
                    if(path.includes("PKCS11Modules")) {
                        const id=path.split('\\\\').pop();
                        if (!id.startsWith("ru_ca_list_")) return undefined;
                        return root===Ci.nsIWindowsRegKey.ROOT_KEY_CURRENT_USER ? win.testManifest : undefined;
                    }
                    return old.call(this,root,path,...rest);
                };""",str(downloads))
            assert b.call("Addon:Install",path=str(kit/"firefox-switcher.xpi"),temporary=True)["value"]==ADDON
            origin=b.js("return WebExtensionPolicy.getByID(arguments[0]).getURL('')",ADDON)
            b.context("content")
            manage=origin+"manage.html"
            with zipfile.ZipFile(kit/"firefox-switcher.xpi") as xpi:
                popup=origin+"popup.html" if "popup.html" in xpi.namelist() else None
            if popup:
                navigate(b,manage)
            else:
                toolbar_click(b)
                select_settings(b,manage)
            wait(b,"!document.querySelector('#setup').hidden")
            select_file(b,"#zipInput",package.resolve())
            wait(b,"document.querySelectorAll('#files li').length===4",30)
            work=Path(b.js("return document.querySelector('#folder').textContent"))
            assert work.is_relative_to(downloads)
            print("Prepared working folder",work,flush=True)
            manifest=next(work.glob("*.json"))
            reg=(work/"Firefox-folder.reg").read_text(encoding="utf-16")
            assert manifest.stem in reg and str(manifest).replace("\\","\\\\") in reg
            for src in kit.glob("*.crt"): assert src.read_bytes()==(work/src.name).read_bytes()
            wait(b,"!document.querySelector('#register').hidden")
            b.js("document.querySelector('#checkReg').click()")
            wait(b,"document.querySelector('#notice').textContent.includes('не видит запись')")
            # Substitute only the final OS launch. The UI must target the real downloaded certificate.
            b.context("chrome")
            b.js("""const [path,done]=arguments; const win=Services.wm.getMostRecentWindow("navigator:browser");
                 const {Downloads}=ChromeUtils.importESModule("resource://gre/modules/Downloads.sys.mjs");
                 Downloads.getList(Downloads.ALL).then(l=>l.getAll()).then(items=>{
                    const d=items.find(x=>x.target.path===path);
                    d.launch=async()=>{win.testOpenedFile=d.target.path;};
                    done(true);
                 }).catch(e=>done(String(e)));""",str(work/"ecdsa-a1.crt"), async_=True)
            b.context("content")
            open_file="#files li:nth-child(4) button:first-child"
            wait(b,"!document.querySelector("+json.dumps(open_file)+").disabled")
            element=b.call("WebDriver:FindElement",using="css selector",value=open_file)["value"][ELEMENT]
            b.call("WebDriver:ElementClick",id=element)
            b.context("chrome")
            wait(b,"Services.wm.getMostRecentWindow('navigator:browser').testOpenedFile === "+json.dumps(str(work/"ecdsa-a1.crt")))
            b.js("Services.wm.getMostRecentWindow('navigator:browser').testManifest=arguments[0]",str(manifest))
            b.context("content")
            b.js("document.querySelector('#checkReg').click()")
            wait(b,"!document.querySelector('#collection').hidden && document.querySelector('#register').hidden")
            print("PASS registry binding/reload and real file selected by the local link",flush=True)
            original=(work/"ecdsa-a1.crt").read_bytes()
            (work/"ecdsa-a1.crt").write_bytes(original+b"\n")
            if popup:
                assert popup_state(b,popup)=="Модуль выключен"
                b.js("document.querySelector('#toggle').click()")
                wait(b,"document.querySelector('#state').textContent==='Не удалось выполнить операцию'")
                assert popup_state(b,popup)=="Модуль выключен"
            else:
                toolbar_click(b)
                select_settings(b,manage)
                wait(b,"document.querySelector('#notice').textContent.length>0")
            (work/"ecdsa-a1.crt").write_bytes(original)
            for host,path in HOSTS.items():
                assert navigate(b,"https://"+host+path).startswith("about:certerror")
            b.context("chrome")
            b.js("""const {CustomizableUI}=ChromeUtils.importESModule("moz-src:///browser/components/customizableui/CustomizableUI.sys.mjs");
                const id=arguments[0].replace(/[^a-zA-Z0-9_-]/g,'_')+'-browser-action';
                CustomizableUI.addWidgetToArea(id,CustomizableUI.AREA_NAVBAR);""",ADDON)
            b.context("content")
            switch(b,popup,True)
            b.context("chrome")
            badge=b.js("""const {CustomizableUI}=ChromeUtils.importESModule("moz-src:///browser/components/customizableui/CustomizableUI.sys.mjs");
                const w=Services.wm.getMostRecentWindow("navigator:browser");
                const id=arguments[0].replace(/[^a-zA-Z0-9_-]/g,'_')+'-browser-action';
                const widget=CustomizableUI.getWidget(id)?.forWindow(w)?.node;
                const button=widget?.querySelector('.webextension-browser-action');
                return button ? [button.querySelector('.toolbarbutton-badge')?.textContent,
                    button.getAttribute('tooltiptext'),button.style.getPropertyValue('--webextension-toolbar-image')] : null;""",ADDON)
            assert badge and badge[0]=="" and "включены" in badge[1] and "/switch.svg" in badge[2], badge
            b.context("content")
            for host,path in HOSTS.items():
                uri=navigate(b,"https://"+host+path)
                verdict=verify(b,certs[host][0],host)
                print("ON",host,uri,verdict,flush=True)
                assert uri.startswith("https://"+host+"/") and verdict["code"]==0
                if host=="sso.compel.ru":
                    assert verdict["root"]=="0a3c804acf2e70223e222d6599eb788dcca3eeccf7f2667cb371c178ad07db51"
                    assert b.js("return performance.getEntriesByType('navigation')[0].responseStatus")==200
                    login="https://sso.compel.ru/auth/realms/compel/protocol/openid-connect/auth?client_id=sds-sso"
                    assert navigate(b,login).startswith("https://sso.compel.ru/")
            switch(b,popup,False)
            for host in HOSTS: assert verify(b,certs[host][0],host)["code"]==-8179
            print("PASS one switch accepts and rejects both chains", flush=True)
            selected,server=local_fixture(d)
            switch(b,popup,True)
            assert verify(b,server,"local.test")["code"]!=0
            if popup:
                navigate(b,manage)
            else:
                open_settings_menu(b)
                select_settings(b,manage)
                assert verify(b,certs["sso.compel.ru"][0],"sso.compel.ru")["code"]==0
            select_file(b,"#certInput",selected)
            wait(b,"!document.querySelector('#preview').hidden")
            b.js("document.querySelector('#accept').click()")
            wait(b,"document.querySelectorAll('#files li').length===5")
            added=next((work/"user-roots").rglob("*.cer"))
            assert added.name==selected.name and added.read_bytes()==selected.read_bytes()
            assert verify(b,server,"local.test")["code"]==0
            b.js("document.querySelector('#files li:last-child button:last-child').click()")
            wait(b,"document.querySelectorAll('#files li').length===4")
            assert verify(b,server,"local.test")["code"]!=0
            switch(b,popup,False)
            print("PASS add and remove selected local DER CA while enabled; trust checked each time",flush=True)
        except BaseException:
            b.context("chrome")
            print("console",b.js("""return Services.console.getMessageArray().map(m=>m.message || '')
                .filter(m=>/addModule|pkcs11|NS_ERROR_FAILURE|download interrupted/i.test(m)).slice(-12)"""),flush=True)
            raise
        finally:
            b.close()

if __name__=="__main__":
    main()
