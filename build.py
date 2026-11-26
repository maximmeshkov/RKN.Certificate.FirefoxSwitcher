"""Build the Windows x64 kit using Python 3 and the Visual Studio C++ tools."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent
NATIVE = ROOT / "native"
DIST = ROOT / "dist"
CERTIFICATES = {
    'russian_trusted_root_ca_pem.crt': '936a43fea6e8e525bcc0f81acd9c3d21b4fc4b9b68acea7906d698005afc6504',
    'russian_trusted_sub_ca_pem.crt': 'f0ae589f36774f29ef3648f7984b08d42fcce6f1ffeeb6236d773daeb2744ea6',
    'russian_trusted_sub_ca_2024_pem.crt': '6f9d829c8e6712444fce3624658d8788672849c5d5b7b53fd9cf7e83eac4193e',
    'ecdsa-a1.crt': 'c0d07f5f0583ca143db62eefe5af84163ca6515773d53d53ba25f843972ef736',
}


def compiler_env():
    if shutil.which("cl") and os.environ.get("VSCMD_ARG_TGT_ARCH") == "x64":
        return os.environ.copy()
    finder = Path(os.environ["ProgramFiles(x86)"]) / "Microsoft Visual Studio/Installer/vswhere.exe"
    install = subprocess.check_output([finder, "-latest", "-products", "*", "-requires",
        "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"],
        encoding="mbcs").strip()
    if not install:
        raise SystemExit("Visual Studio C++ x64 tools are required for rebuilding the DLL.")
    setup = Path(install) / "VC/Auxiliary/Build/vcvars64.bat"
    command = f'call "{setup}" >nul && set'
    env = os.environ.copy()
    env["PATH"] = str(finder.parent) + os.pathsep + env["PATH"]
    output = subprocess.check_output(command, shell=True, env=env, encoding="mbcs", errors="replace")
    return dict(line.split("=", 1) for line in output.splitlines() if "=" in line and not line.startswith("="))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--prepare-folder", type=Path, help="Prepare files and a local registry binding, without importing it")
    target = parser.parse_args().prepare_folder
    DIST.mkdir(exist_ok=True)
    extension = ROOT / "extension"
    version = json.loads((extension / "manifest.json").read_text(encoding="utf-8"))["version"]
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        dll = tmp / "ru_ca_list.dll"
        env = compiler_env()
        search = next(value for key, value in env.items() if key.upper() == "PATH")
        cl = shutil.which("cl.exe", path=search)
        if not cl:
            raise SystemExit("cl.exe missing from the x64 compiler environment")
        subprocess.run([cl, "/nologo", "/std:c++17", "/EHsc", "/O2", "/MT", "/LD",
            "/W4", "/WX", "/guard:cf", str(NATIVE / "module.cpp"),
            "/link", "crypt32.lib", "/EXPORT:C_GetFunctionList", "/DYNAMICBASE", "/NXCOMPAT", "/Brepro",
            "/OUT:" + str(dll)], cwd=tmp, env=env, check=True)
        xpi = tmp / "firefox-switcher.xpi"
        with zipfile.ZipFile(xpi, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for file in sorted(extension.iterdir()):
                archive.write(file, file.name)
            pins = {dll.name: hashlib.sha256(dll.read_bytes()).hexdigest(), **CERTIFICATES}
            archive.writestr("kit.json", json.dumps(pins))
        manifest = tmp / "ru_ca_folder.json"
        manifest.write_text(json.dumps({"name":"ru_ca_folder", "type":"pkcs11", "path":dll.name,
            "description":"Firefox HTTPS CA folder", "allowed_extensions":["ru-tls-switch@firefox-switcher.local"]},
            indent=2), encoding="utf-8")
        viewer = tmp / "Сертификаты.html"
        html = (extension / "manage.html").read_text(encoding="utf-8")
        html = html.replace('<link rel="stylesheet" href="manage.css">',
            "<style>" + (extension / "manage.css").read_text(encoding="utf-8") + "</style>")
        for script in ("certificate.js","manage.js"):
            html = html.replace(f'<script src="{script}"></script>',
                "<script>" + (extension / script).read_text(encoding="utf-8") + "</script>")
        viewer.write_text(html, encoding="utf-8")
        components = [xpi, dll, manifest, viewer, ROOT / "package/README.txt",
                      ROOT / "package/Запустить Firefox.cmd", ROOT / "package/start-firefox.ps1"]
        binary = dll.read_bytes()
        for filename, pin in CERTIFICATES.items():
            source = ROOT / "certificates" / filename
            pem = source.read_bytes()
            der = ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))
            if hashlib.sha256(pem).hexdigest() != pin:
                raise ValueError(f"Official file mismatch: {filename}")
            if der in binary or pem in binary:
                raise ValueError(f"Certificate embedded in DLL: {filename}")
            components.append(source)
        sums = tmp / "SHA256SUMS.txt"
        sums.write_text("".join(f"{hashlib.sha256(file.read_bytes()).hexdigest()}  {file.name}\n"
                                for file in components), encoding="utf-8")
        components.append(sums)
        release = DIST / version
        release.mkdir(exist_ok=True)
        bundle = f"Firefox-Certificate-Switcher-{version}-win-x64.zip"
        with zipfile.ZipFile(tmp / bundle, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for file in components:
                archive.write(file, file.name)
        for artifact in components:
            shutil.copyfile(artifact, release / artifact.name)
        shutil.copyfile(tmp / bundle, DIST / bundle)
        print(release)
        if target is not None:
            folder = target.resolve(strict=True)
            if not folder.is_dir():
                raise ValueError("Select an existing directory")
            reg = tmp / "Firefox-folder.reg"
            path = str(folder / manifest.name).replace("\\","\\\\")
            record = ('Windows Registry Editor Version 5.00\r\n\r\n'
                      '[HKEY_CURRENT_USER\\Software\\Mozilla\\PKCS11Modules\\ru_ca_folder]\r\n'
                      f'@="{path}"\r\n')
            reg.write_bytes(record.encode("utf-16"))
            staged = [*components, reg]
            previous = DIST / "0.5.1"
            for f in staged:
                dest = folder / f.name
                if dest.is_symlink() or dest.is_junction():
                    raise ValueError(f"Refusing to overwrite a link: {dest}")
                if dest.exists() and dest.read_bytes()!=f.read_bytes():
                    old = previous / f.name
                    if not old.is_file() or old.read_bytes()!=dest.read_bytes():
                        raise FileExistsError(f"Preserving a different existing file: {dest}")
            for f in staged:
                dest = folder / f.name
                if dest.exists() and dest.read_bytes()==f.read_bytes():
                    continue
                with tempfile.NamedTemporaryFile(dir=folder, delete=False) as scratch:
                    temp_path = Path(scratch.name)
                    scratch.write(f.read_bytes())
                try:
                    os.replace(temp_path, dest)
                finally:
                    temp_path.unlink(missing_ok=True)
            print(folder)


if __name__ == "__main__":
    main()
