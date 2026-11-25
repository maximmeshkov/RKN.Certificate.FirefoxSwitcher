const moduleName = "ru_ca_folder";
let toolbarError = "", queue = Promise.resolve();

async function installed(name) {
  try { return await browser.pkcs11.isModuleInstalled(name); }
  catch (e) {
    if (e.message?.includes("No such PKCS#11 module")) return null;
    throw e;
  }
}

async function status() {
  const {kit, folder = ""} = await browser.storage.local.get(["kit","folder"]);
  const candidates = new Map([["ru_ca_switch","ru_ca_switch.dll"],["ru_ca_files","0.4.0"]]);
  if (kit?.moduleName) candidates.set(kit.moduleName, kit.version);
  // A temporary uninstall can erase local preferences while leaving an old NSS module active.
  const history = await browser.downloads.search({filenameRegex:"[/\\\\]ru_ca_list_[0-9a-f]{32}\\.json$"});
  for (const item of history) {
    const m=item.filename.replaceAll("\\","/").match(/\/Firefox-Certificate-Switcher\/(ru_ca_list_[0-9a-f]{32})\/([^/]+)\/\1\.json$/);
    if (m && (!item.byExtensionId || item.byExtensionId===browser.runtime.id)) candidates.set(m[1],m[2]);
  }
  const legacy=[];
  for (const [name,label] of candidates) if (await installed(name)) legacy.push({name,label});
  const active=await installed(moduleName);
  let source=folder;
  if (active) {
    const slots=await browser.pkcs11.getModuleSlots(moduleName);
    const path=slots[0]?.name;
    if (typeof path==="string" && /^(?:[a-z]:\\|\\\\)/i.test(path)) {
      source=path;
      if (source!==folder) await browser.storage.local.set({folder:source});
    } else source="";
  }
  const on=Boolean(active || legacy.length);
  const title=legacy.length ? "Подключён модуль "+legacy.map(m=>m.label).join(", ") :
    active===null ? "Сертификаты HTTPS · Подключить папку" :
    "Сертификаты HTTPS · "+(on?"включены":"выключены");
  await browser.browserAction.setBadgeText({text:""});
  await browser.browserAction.setIcon({path:on?"switch.svg":"off.svg"});
  await browser.browserAction.setTitle({title});
  return {active, ready:active!==null, legacy, on, folder:source, title, error:toolbarError};
}
async function clickToolbar() {
  toolbarError="";
  try {
    const s=await status();
    if (s.on) {
      for (const m of s.legacy) await browser.pkcs11.uninstallModule(m.name);
      if (s.active) await browser.pkcs11.uninstallModule(moduleName);
    } else if (s.ready) {
      await browser.pkcs11.installModule(moduleName);
    } else {
      await browser.runtime.openOptionsPage();
      return;
    }
    const next=await status();
    if (!next.ready && !next.on) await browser.runtime.openOptionsPage();
  } catch(e) {
    toolbarError="Не удалось переключить сертификаты. "+e.message;
    await browser.runtime.openOptionsPage();
  } finally {
    await browser.runtime.sendMessage({event:"refresh"}).catch(()=>{});
  }
}
browser.browserAction.onClicked.addListener((_tab,info)=>{
  if (info?.button) return;
  queue=queue.then(clickToolbar,clickToolbar);
});
browser.runtime.onMessage.addListener(msg=>{
  if (msg.action==="status") return status().catch(e=>({error:e.message}));
  if (msg.action==="disableOld") {
    queue=queue.then(async()=>{
      const s=await status();
      for (const m of s.legacy) await browser.pkcs11.uninstallModule(m.name);
      return status();
    });
    return queue;
  }
});
browser.menus.create({id:"files",title:"Сертификаты на компьютере…",contexts:["browser_action"]});
browser.menus.onClicked.addListener(info=>{
  if(info.menuItemId==="files") return browser.runtime.openOptionsPage();
});
status().catch(()=>{});

