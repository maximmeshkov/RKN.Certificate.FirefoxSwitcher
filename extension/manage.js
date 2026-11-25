const $=id=>document.getElementById(id);
const local=location.protocol==="file:";
const originalNames=["russian_trusted_root_ca_pem.crt","russian_trusted_sub_ca_pem.crt",
  "russian_trusted_sub_ca_2024_pem.crt","ecdsa-a1.crt"];
let folder="";
function localFolder() {
  const u=new URL(".",location.href);
  const p=decodeURIComponent(u.pathname).replace(/^\/([a-z]:)/i,"$1").replaceAll("/","\\").replace(/\\$/,"");
  return u.host?"\\\\"+u.host+p:p;
}
function fileItem(name,detail="",diskLink=local) {
  const li=document.createElement("li");
  const title=document.createElement(diskLink?"a":"strong");
  title.textContent=name;
  if (diskLink) title.href="./"+encodeURIComponent(name);
  li.append(title);
  if(detail){const note=document.createElement("small");note.textContent=detail;li.append(note);}
  return li;
}
for(const name of originalNames) $("official").append(fileItem(name));
function displayFolder(p) {
  folder=p;
  $("folder").textContent=p || "Полный путь указан в Firefox-folder.reg и на локальной странице Сертификаты.html рядом с DLL.";
  if(p && !$("path").value) $("path").value=p;
  $("directory").hidden=!local;
  $("copy").hidden=local || !p;
  $("viewer").textContent=local?"":"Ссылки на оригиналы открываются в локальном файле "+(p?p+"\\":"")+"Сертификаты.html.";
}
async function refresh() {
  const s=await browser.runtime.sendMessage({action:"status"});
  if(!s) throw Error("Firefox не ответил.");
  $("notice").textContent=s.error||"";
  $("migration").hidden=!s.legacy?.length;
  if(s.legacy?.length) $("old").textContent=s.title;
  $("setup").hidden=Boolean(s.ready || s.legacy?.length);
  $("state").textContent=s.on ? "Сертификаты включены для HTTPS в этом профиле." : "Сертификаты выключены.";
  displayFolder(s.folder||"");
}
function showError(e){$("notice").textContent=e.message||String(e);}
$("binding").onsubmit=async e=>{
  e.preventDefault();
  try {
    const p=$("path").value.trim().replace(/^"(.*)"$/,"$1").replaceAll("/","\\").replace(/\\$/,"");
    if(!/^(?:[a-z]:\\|\\\\[^\\]+\\[^\\]+)/i.test(p) || /[<>"|?*\x00-\x1f]/.test(p) || p.split("\\").some(v=>v==="."||v===".."))
      throw Error("Укажите полный путь к папке Windows.");
    const path=(p+"\\ru_ca_folder.json").replaceAll("\\","\\\\");
    const registry="Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\Mozilla\\PKCS11Modules\\ru_ca_folder]\r\n@=\""+path+"\"\r\n";
    const units=new Uint16Array(registry.length+1); units[0]=0xfeff;
    for(let i=0;i<registry.length;i++) units[i+1]=registry.charCodeAt(i);
    const a=document.createElement("a");
    const url=URL.createObjectURL(new Blob([units],{type:"application/octet-stream"}));
    a.href=url;a.download="Firefox-folder.reg";a.click();setTimeout(()=>URL.revokeObjectURL(url),60000);
    if(!local) await browser.storage.local.set({folder:p});
    $("notice").textContent="Откройте Firefox-folder.reg и подтвердите привязку папки.";
  }catch(err){showError(err);}
};
$("inspect").onclick=()=>$("input").click();
$("input").onchange=async()=>{
  const selected=Array.from($("input").files);
  const files=selected.filter(f=>f.webkitRelativePath.split("/").length===2 && /\.(crt|cer|pem|der)$/i.test(f.name));
  $("files").replaceChildren(); $("extra").hidden=false;
  if(!files.length) {$("notice").textContent="В выбранной папке нет файлов сертификатов.";return;}
  // External links on the local page may only be relative to its own directory.
  const directory=selected[0].webkitRelativePath.split("/")[0];
  for (const f of files) {
    let detail;
    try {
      if(f.size>65536) throw Error("Файл больше 64 КиБ");
      const cert=certificateInfo(await f.arrayBuffer());
      detail=(cert.cn || "X.509")+" · SHA-256 "+await sha256(cert.der);
    }catch(e){detail=e.message;}
    $("files").append(fileItem(f.name,detail,false));
  }
  $("notice").textContent="Выбрана папка «"+directory+"». Показаны файлы на диске.";
};
$("copy").onclick=()=>navigator.clipboard.writeText(folder).catch(showError);
if(local){
  displayFolder(localFolder());$("path").readOnly=true;$("setup").hidden=false;$("refresh").hidden=true;
}else{
  $("refresh").onclick=()=>browser.runtime.reload();
  $("disableOld").onclick=()=>browser.runtime.sendMessage({action:"disableOld"}).then(refresh).catch(showError);
  browser.runtime.onMessage.addListener(m=>{if(m.event==="refresh") refresh().catch(showError);});
  refresh().catch(showError);
}

