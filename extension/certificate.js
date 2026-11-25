// Decode only the fields used by the chooser. Windows verifies the self-signature on activation.
function certificateInfo(buffer) {
  const input = new Uint8Array(buffer);
  if (!input.length || input.length > 65536) throw Error("Выберите один сертификат размером до 64 КБ.");
  let der = input;
  if (input[0] !== 48) {
    const match = /^\s*-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+)\s*-----END CERTIFICATE-----\s*$/.exec(new TextDecoder().decode(input));
    if (!match) throw Error("Нужен один сертификат в формате PEM или DER.");
    der = Uint8Array.from(atob(match[1].replace(/\s/g, "")), c => c.charCodeAt(0));
  }
  function nodes(data) {
    const out = [];
    for (let i = 0; i < data.length;) {
      if (i + 2 > data.length) throw Error("Повреждённый сертификат.");
      const tag = data[i++];
      let len = data[i++];
      if (len & 128) {
        const width = len & 127;
        if (!width || width > 3 || i + width > data.length) throw Error("Некорректная длина DER.");
        len = 0;
        for (let j = 0; j < width; j++) len = len * 256 + data[i++];
      }
      if (i + len > data.length) throw Error("Неполный файл сертификата.");
      out.push({tag, data: data.subarray(i, i + len)});
      i += len;
    }
    return out;
  }
  const hex = bytes => Array.from(bytes, x => x.toString(16).padStart(2, "0")).join("");
  const top = nodes(der);
  if (top.length !== 1 || top[0].tag !== 48) throw Error("Ожидается сертификат X.509.");
  const tbs = nodes(nodes(top[0].data)[0].data);
  const off = tbs[0].tag === 160 ? 1 : 0;
  const subject = tbs[off + 4].data;
  let cn = "";
  for (const set of nodes(subject)) for (const attr of nodes(set.data)) {
    const [oid, value] = nodes(attr.data);
    if (hex(oid.data) === "550403") cn = new TextDecoder().decode(value.data);
  }
  const extensions = tbs.find(x => x.tag === 163);
  let ca = false;
  if (extensions) for (const ext of nodes(nodes(extensions.data)[0].data)) {
    const fields = nodes(ext.data);
    if (hex(fields[0].data) === "551d13") {
      ca = nodes(nodes(fields.at(-1).data)[0].data).some(n => n.tag === 1 && n.data[0] === 255);
    }
  }
  return {der, cn, root: ca && hex(subject) === hex(tbs[off + 2].data)};
}
async function sha256(data) {
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", data)), b => b.toString(16).padStart(2,"0")).join("");
}
