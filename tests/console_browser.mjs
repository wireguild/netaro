import {protocolEditors} from "./console_protocols.mjs"
import {walk, checkAccessChanges, resourceLifecycle} from "./console_walk.mjs"
import assert from "node:assert/strict";
import {createHmac,randomUUID} from "node:crypto"
import {readFileSync,writeFileSync} from "node:fs"
const panelBase = process.env.NETARO_TEST_PATH ? "/"+process.env.NETARO_TEST_PATH : ""
const address = new URL("https://netaro.internal:"+Number(process.env.NETARO_TEST_PORT)+panelBase+"/")
const debuggerURL = new URL("http://127.0.0.1:"+Number(process.env.NETARO_TEST_BROWSER)+"/")
const password=readFileSync(process.env.NETARO_TEST_PASSWORD,"utf8").trim()
const prefix="ui_"+randomUUID().slice(0,8)

const tab = await fetch(new URL("/json/new?about:blank", debuggerURL), { method: "PUT" }).then(response => response.json());
const socket = new WebSocket(tab.webSocketDebuggerUrl);
await new Promise((resolve, reject) => {
  socket.addEventListener("open", resolve, { once: true });
  socket.addEventListener("error", reject, { once: true });
});
const commands = new Map();
socket.addEventListener("close", () => {
  for (const command of commands.values()) command.reject(new Error("Chrome disconnected"));
  commands.clear();
});
const responses = [];
let metricsRequests = 0;
const errors = [];
let sequence = 0;
socket.addEventListener("message", ({ data }) => {
  const { id, result, error, method, params } = JSON.parse(data);
  if (id) {
    const command = commands.get(id);
    commands.delete(id);
    if (error) command.reject(error);
    else command.resolve(result);
  }
  if (method === "Network.requestWillBeSent" && new URL(params.request.url).pathname === panelBase+"/console/metrics") metricsRequests++;
  if (method === "Network.responseReceived") {
    const response = params.response;
    const url = new URL(response.url);
    if (url.origin === address.origin) responses.push({ path: url.pathname.startsWith(panelBase+"/") ? url.pathname.slice(panelBase.length) : url.pathname, status: response.status });
  }
  if (method === "Runtime.exceptionThrown") errors.push(params.exceptionDetails.exception?.description || params.exceptionDetails.text);
  if (method === "Audits.issueAdded" && params.issue.code === "ContentSecurityPolicyIssue") errors.push(params.issue.code);
});

function send(method, params = {}) {
  return new Promise((resolve, reject) => {
    commands.set(++sequence, { resolve, reject });
    socket.send(JSON.stringify({ id: sequence, method, params }));
  });
}
async function checkAccessBadges(totp) {
 await wait(enabled=>{
   const badges=[...document.querySelectorAll('main [data-slot="badge"]')]
   return [[enabled?"Включена":"Выключена",enabled],["Включены",true]].every(([label,on])=>{
     const badge=badges.find(node=>node.textContent.trim()===label)
     return badge?.dataset.variant===(on?"secondary":"outline") &&
       badge.classList.contains("text-success")===on &&
       !!badge.querySelector('svg[data-icon="inline-start"]')
   })
 },totp)
}
async function checkDownload(selector,path){
 const start=responses.length
 await send("Browser.setDownloadBehavior",{behavior:"deny"})
 try{
   await click(selector)
   for(let i=0;i<100;i++){
     if(responses.slice(start).some(r=>r.path===path&&r.status===200)) return
     await new Promise(resolve=>setTimeout(resolve,100))
   }
   throw new Error("Missing signed download "+path)
 }finally{
   await send("Browser.setDownloadBehavior",{behavior:"default"})
 }
}
async function evaluate(fn, ...args) {
  const result = await send("Runtime.evaluate", {
    expression: `(${fn})(...${JSON.stringify(args)})`, returnByValue: true, awaitPromise: true,
  });
  if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description || result.exceptionDetails.text);
  return result.result.value;
}
async function wait(fn, ...args) {
  const due = Date.now() + 16_000;
  do {
    const value = await evaluate(fn, ...args);
    if (value) return value;
    await new Promise(resolve => setTimeout(resolve, 125));
  } while (Date.now() < due);
  const notices = await evaluate(() => [...document.querySelectorAll('[data-notice],[role="dialog"] [role="alert"]')].map(node => node.textContent));
  throw new Error(`Timed out: ${fn}. Arguments: ${JSON.stringify(args.slice(0, 1))}. Notices: ${JSON.stringify(notices)}. Latest HTTP: ${JSON.stringify(responses.slice(-10))}`);
}

const heading = text => wait(value => document.querySelector("h1")?.textContent === value, text);
const shown = selector => wait(value => Boolean(document.querySelector(value)?.getClientRects().length), selector);
const textIn = (selector, text) => wait((s, value) => document.querySelector(s)?.textContent.includes(value), selector, text);
const button = (text, scope = "body") => wait((value, within) => {
  if (within === "body" && document.querySelector('[role="dialog"]')) return false;
  const target = Array.from(document.querySelectorAll(within + " button"))
    .find(node => node.textContent.trim() === value && node.getClientRects().length && !node.disabled);
  if (!target) return false;
  if (target.getAttribute("aria-haspopup") === "menu") {
    target.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true, cancelable: true, button: 0 }));
  } else if (target.getAttribute("role") === "tab") {
    target.dispatchEvent(new MouseEvent("mousedown", { bubbles: true, cancelable: true, button: 0 }));
  } else target.click();
  return true;
}, text, scope);
const click = selector => wait(value => {
  const target = document.querySelector(value);
  if (!target?.getClientRects().length) return false;
  if (target.getAttribute("aria-haspopup") === "menu") {
    target.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true, cancelable: true, button: 0 }));
  } else if (target.getAttribute("role") === "tab") {
    target.dispatchEvent(new MouseEvent("mousedown", { bubbles: true, cancelable: true, button: 0 }));
  } else target.click();
  return true;
}, selector);
const accountItem = label => wait(value => {
  const target = [...document.querySelectorAll('[role="menuitem"]:not([data-disabled])')]
    .find(item => item.textContent.trim() === value);
  if (!target) return false;
  target.click();
  return true;
}, label);

const fill = (selector, value) => wait((query, text) => {
  const field = document.querySelector(query);
  if (!field) return false;
  if (field.matches('[role="combobox"]') && !(field instanceof HTMLInputElement)) {
    if (field.getAttribute("aria-expanded") !== "true") {
      field.click();
      return false;
    }
    const option = [...document.querySelectorAll('[role="option"]')]
      .find(item => item.dataset.value === String(text));
    if (!option) return false;
    option.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
    return true;
  }
  const prototype = field instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  Object.getOwnPropertyDescriptor(prototype, "value").set.call(field, text);
  field.dispatchEvent(new Event("input", { bubbles: true }));
  return true;
}, selector, value);
function totp(secret, offset = 0) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = secret.replace(/\s/g, "").split("").map(character => alphabet.indexOf(character)
    .toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g).map(value => parseInt(value, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + offset));
  const digest = createHmac("sha256", key).update(counter).digest();
  return String((digest.readUInt32BE(digest.at(-1) & 15) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

async function openTab(route) {
 await evaluate(path=>{location.hash="/"+path},route)
 await wait(path=>location.hash==="#/"+path,route)
}
async function section(route, label) {
  await click(`nav a[href="#/${route}"]`);
  await heading(label);
}
try {
 await send("Runtime.enable")
 await send("Network.enable")
 await send("Audits.enable")

 const size=async width=>send("Emulation.setDeviceMetricsOverride",{width,height:width<600?850:940,deviceScaleFactor:1,mobile:width<600})
 // Count the actual first render, including modulepreload and dynamic imports.
 // The Russian console uses the built-in strings without a translation catalog.
 const checkScripts=async (page,budget)=>{
   const bytes=await evaluate(()=>performance.getEntriesByType("resource")
     .filter(entry=>new URL(entry.name).pathname.endsWith(".js"))
     .reduce((sum,entry)=>sum+entry.decodedBodySize,0))
   assert.ok(bytes>0 && bytes<=budget,`${page} loaded ${bytes} JS bytes, budget ${budget}`)
   console.log(page,"JS bytes",bytes)
 }
 await size(1440)
 await send("Page.navigate",{url:address.href})
 await heading("Вход в Netaro")
 await checkScripts("login",500_000)
 if(process.env.NETARO_DISPOSABLE==="yes"&&process.env.NETARO_EMPTY_MASTER==="yes"){
   await evaluate(()=>{
     const original=Storage.prototype.setItem
     Storage.prototype.setItem=function(key,value){
       if(key==="awgr.lang")throw new DOMException("Storage full","QuotaExceededError")
       return original.call(this,key,value)
     }
     window.restoreStorage=()=>{Storage.prototype.setItem=original;delete window.restoreStorage}
   })
   try {
     await fill('[role="combobox"][aria-label="Язык интерфейса"]',"en")
     await textIn("body","Не удалось сохранить язык")
   } finally {
     await evaluate(()=>window.restoreStorage())
   }
 }
 assert.equal(await evaluate(()=>document.querySelectorAll('input[name="username"],input[name="login"]').length),0)
 await fill('input[name="password"]',password)
 if(process.env.NETARO_DISPOSABLE==="yes"&&process.env.NETARO_EMPTY_MASTER==="yes"){
   // The server can enforce a configurable IP ban without sending Retry-After.
   await evaluate(()=>{
     const original=window.fetch
     window.fetch=async(url,init)=>new URL(url,location.href).pathname.endsWith("/login")
       ? new Response("limited",{status:429}) : original(url,init)
     window.restoreLogin=()=>{window.fetch=original;delete window.restoreLogin}
   })
   try {
     await button("Войти")
     await textIn("main","Слишком много попыток")
     assert.equal(await evaluate(()=>document.querySelector("main").textContent.includes("через минуту")),false)
   } finally {
     await evaluate(()=>window.restoreLogin())
   }
 }
 const successfulReads=(path,count)=>{
   const reads=performance.getEntriesByType("resource").filter(r=>new URL(r.name).pathname.endsWith(path)&&r.responseStatus===200).length
   return reads>count&&reads
 }
 await button("Войти")
 if(process.env.NETARO_EMPTY_MASTER==="yes"){
 await textIn("main","Скачать приглашение")
 assert.equal(await evaluate(async()=> (await fetch(new URL("console/state",location.href))).status),401)
 assert.equal(await evaluate(async()=> (await window.netaroSession.request("/console/state")).status),200)
 assert.equal(await evaluate(async()=> (await window.netaroSession.request("/forms")).status),404)
 console.log("Session proof and removal of fallback forms PASS")
 await openTab("cluster/maintenance")
 await textIn("main","Версии мастера и шлюзов")
 await textIn("main","Обновить данные")
 const beforeReload=await wait(successfulReads,"/console/system",0)
 await button("Обновить данные","main")
 await wait(successfulReads,"/console/system",beforeReload)
 assert.equal(await evaluate(()=>document.body.textContent.includes("Мастер принял изменение")),false)
 await openTab("cluster/templates")
 await textIn("main","Шаблонов пока нет")
 const beforeTemplates=await wait(successfulReads,"/console/templates",0)
 await button("Обновить данные","main")
 await wait(successfulReads,"/console/templates",beforeTemplates)
 assert.equal(await evaluate(()=>document.body.textContent.includes("Мастер принял изменение")),false)
 // A larger browser font moves the 48rem desktop breakpoint above 850px.
 await send("Page.setFontSizes",{fontSizes:{standard:20}})
 await size(850)
 await shown('nav[aria-label="Навигация"] button[aria-haspopup="dialog"]')
 await button("Ещё",'nav[aria-label="Навигация"]')
 await click('[data-mobile="true"] [data-sidebar="header"] a[href="#/overview"]')
 await wait(()=>location.hash==="#/overview"&&!document.querySelector('[data-mobile="true"][role="dialog"]'))
 await send("Page.setFontSizes",{fontSizes:{standard:16}})
 await openTab("cluster/templates")
 await size(390)
 await wait(()=>!document.querySelector('[data-sidebar="sidebar"]'))
 const expanded = () => document.querySelector('[data-sidebar="trigger"]').getAttribute("aria-expanded")
 assert.equal(await evaluate(expanded), "false")
 const toggleSidebar = () => document.activeElement.dispatchEvent(new KeyboardEvent("keydown",{key:"b",ctrlKey:true,bubbles:true,cancelable:true}))
 await evaluate(toggleSidebar)
 await shown('[data-mobile="true"][role="dialog"]')
 await evaluate(toggleSidebar)
 await wait(()=>!document.querySelector('[data-mobile="true"][role="dialog"]'))
 assert.equal(await evaluate(expanded), "false")
 await click('[data-sidebar="trigger"]')
 await wait(() => document.querySelector('[data-sidebar="trigger"]').getAttribute("aria-expanded") === "true")
 await click('[data-mobile="true"] [data-sidebar="header"] a[href="#/overview"]')
 await wait(()=>location.hash==="#/overview")
 await wait(()=>!document.querySelector('[data-mobile="true"][role="dialog"]'))
 await size(1440)
 await section("cluster","Настройки кластера")
 await button("HTTPS","main")
 await textIn("main","SHA-256")
 await button("Основное","main")
 await button("Изменить адрес","main")
 await fill('[role="dialog"] input[name="address"]',"https://vpn.example.org")
 await evaluate(()=>document.activeElement.dispatchEvent(new KeyboardEvent("keydown",{key:"k",ctrlKey:true,bubbles:true,cancelable:true})))
 await evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>resolve(true)))))
 assert.equal(await evaluate(()=>!!document.querySelector("[cmdk-input]")),false)
 await button("Подтвердить",'[role="dialog"]')
 await textIn("main","https://vpn.example.org")
 await button("Обслуживание","main")
 await textIn("main","Копирование и восстановление")
 await textIn("main","Обновления Netaro")
 await button("Настроить обновления","main")
 await fill('[role="dialog"] input[name="update_hours"]',"12")

 await button("Сохранить",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 await wait(async()=> (await (await window.netaroSession.request("/console/lists?providers")).json()).Network.Hours===12)
 if(process.env.NETARO_TEST_BUNDLE==="yes"){
 await button("Копирование и восстановление","main")
 await button("Скачать копию мастера","main")
 await textIn('[role="dialog"]',"Скачать комплект")
 await evaluate(()=>document.querySelector('[role="dialog"] input[name="cluster"]').click())
 await send("Browser.setDownloadBehavior",{behavior:"deny"})
 await button("Скачать копию",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 assert(responses.some(r=>r.path==="/console/backup"&&r.status===200))
 await send("Browser.setDownloadBehavior",{behavior:"default"})
 }
 await section("cluster","Настройки кластера")
 await button("API и интеграции","main")
 await textIn("main","Создать ключ API")
 assert.equal(await evaluate(()=>document.querySelector("main").textContent.includes("Настроить Telegram")),false)
 await openTab("settings/backup")
 await textIn("main","Расписание копий")
 await textIn("main","Отправка копии в Telegram")
 await button("Настроить Telegram","main")
 await wait(()=>location.hash==="#/settings/notifications")
 await textIn("main","Тестовое сообщение")
 assert.equal(await evaluate(()=>document.querySelector("main").innerText.includes("Расписание копий")),false)
 const confirmTelegram=async(label="Сохранить")=>{
  await button(label,'[role="dialog"]')
  await wait(()=>!document.querySelector('[role="dialog"]'))
 }
 await button("Настроить Telegram","main")
 await shown('[role="dialog"] [name="notify"]')
 assert.equal(await evaluate(()=>document.querySelector('[role="dialog"]').innerText.includes("Категории уведомлений")),false)
 await click('[role="dialog"] [name="notify"]')
 await wait(()=>document.querySelector('[role="dialog"]').innerText.includes("раз в 15 минут"))
 await click('[role="dialog"] [name="notify"]')
 await fill('[role="dialog"] input[name="token"]',"123456:synthetic_fixture_token_123456")
 await fill('[role="dialog"] input[name="secret"]',"synthetic_webhook_fixture_123")
 await fill('[role="dialog"] input[name="chat_id"]',"-1001234567890")
 await confirmTelegram()
 await textIn("main","-1001234567890")
 await button("Тестовое сообщение","main")
 await wait(()=>document.querySelector('[role="dialog"] input[name="token"]')?.value==="" && document.querySelector('[role="dialog"] input[name="chat"]')?.value==="-1001234567890")
 await button("Отмена",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 await button("Настроить Telegram","main")
 await wait(()=>document.querySelector('[role="dialog"] input[name="token"]')?.value==="" && document.querySelector('[role="dialog"] input[name="chat_id"]')?.value==="-1001234567890")
 const clearSecret='[role="dialog"] input[name="clear_secret"]'
 await shown(clearSecret)
 await fill('[role="dialog"] input[name="secret"]',"replacement_webhook_fixture_123")
 await wait(()=>!document.querySelector('[role="dialog"]').innerText.includes("Удалить секрет вебхука"))
 await fill('[role="dialog"] input[name="secret"]',"")
 await shown(clearSecret)
 await fill('[role="dialog"] input[name="backup_pw"]',"acceptance-only-secret")
 await fill('[role="dialog"] input[name="repeat_pw"]',"acceptance-only-secret")
 await fill('[role="dialog"] input[name="chat_id"]',"987654321")
 await confirmTelegram()
 await textIn("main","987654321")
 await wait(async()=> (await (await window.netaroSession.request("/console/integrations")).json()).HasBackupPassword===true)
 await button("Отключить Telegram","main")
 await confirmTelegram("Отключить Telegram")
 await openTab("settings/backup")
 await textIn("main","Укажите ID чата в настройках Telegram.")
 await openTab("cluster/security")
 await textIn("main","Сохранить правила входа")
 if(process.env.NETARO_DISPOSABLE==="yes"){
   // Simulate another tab updating the session duration between polls.
   const minutes=await evaluate(async()=>{
     const {policy}=await (await window.netaroSession.request("/console/access")).json()
     policy.Minutes=policy.Minutes===240?239:240
     const response=await window.netaroSession.request("/console/access",{
       method:"POST",body:new URLSearchParams({policy:JSON.stringify(policy)})
     })
     if(response.status!==204)throw Error("Policy update failed")
     return String(policy.Minutes)
   })
   await wait(value=>document.querySelector("#access-Minutes")?.value===value,minutes)
   console.log("Login policy refresh after another tab saved PASS")
 }
 await openTab("account/sessions")
 await button("Выйти","main")
 await heading("Вход в Netaro")
 assert.deepEqual(errors,[])
 console.log("Settings before gateway enrollment PASS")
 }else{
 await heading("Обзор сети")
 await checkScripts("overview",900_000)
 if(process.env.NETARO_DISPOSABLE==="yes"){
   await evaluate(()=>{
     const original=window.fetch
     let at
     window.fetch=async(url,init)=>{
       if(!new URL(url,location.href).pathname.endsWith("/console/events")) return original(url,init)
       at??=Math.floor(Date.now()/1000)
       return Response.json([
         {Seq:2,Action:"recent.event",At:at},
         {Seq:1,Action:"expiring.event",At:at-86400+5},
       ])
     }
     window.restoreEvents=()=>{window.fetch=original;delete window.restoreEvents}
   })
   await openTab("events")
   await textIn("main","expiring.event")
   await fill('[role="combobox"][aria-label="Период журнала"]',"day")
   await textIn("main","За сутки")
   await textIn("main","expiring.event")
   await wait(()=>document.querySelector("main").textContent.includes("recent.event")&&!document.querySelector("main").textContent.includes("expiring.event"))
   await evaluate(()=>window.restoreEvents())
   await openTab("server/protection")
   await button("Добавить правило","main")
   const duration='[data-protection-rule] [id^="protection-duration-"][role="combobox"]'
   await shown(duration)
   const opened=await evaluate(()=>Math.floor(Date.now()/1000))
   const selectedAt=await wait(t=>Math.floor(Date.now()/1000)>t&&Math.floor(Date.now()/1000),opened)
   await fill(duration,"900")
   await wait((selector,start)=>{
     const label=document.querySelector(selector)?.textContent
     for(let i=start;i<=Math.floor(Date.now()/1000);i++){
       if(label===new Date((i+900)*1000).toLocaleString("ru",{timeZone:"UTC"})) return true
     }
   },duration,selectedAt)
   await button("Отмена","main")
 }
 const journalRefresh='#main button[aria-label="Обновить данные"]'
 for(const [route,path] of [["cluster/security-log","/console/events"],["server/security-log","/console/state"]]){
   await openTab(route)
   await wait(page=>document.querySelector("#main")?.dataset.page===page,route.split("/")[0])
   await shown(journalRefresh)
   const beforeRefresh=await wait(successfulReads,path,0)
   await click(journalRefresh)
   await wait(successfulReads,path,beforeRefresh)
   assert.equal(await evaluate(()=>document.body.textContent.includes("Мастер принял изменение")),false)
 }
 await click('[aria-keyshortcuts="Control+k Meta+k"]')
 await shown('[cmdk-input]')
 await textIn('[cmdk-list]',"Выдать профиль")
 await click('[cmdk-item][data-value="Шлюзы"]')
 await heading("Шлюзы")
 await section("overview","Обзор сети")
 await shown('[data-map-node="router"]')
 const capture=async name=>{
   await evaluate(async()=>{await document.fonts.ready})
   await new Promise(resolve=>setTimeout(resolve,450))
   if(process.env.NETARO_SCREENSHOTS)writeFileSync(process.env.NETARO_SCREENSHOTS+"/"+name+".png",Buffer.from((await send("Page.captureScreenshot")).data,"base64"))
   assert.ok(await evaluate(()=>document.documentElement.scrollWidth<=innerWidth),"horizontal overflow "+name)
 }
 await shown('[data-map-inspector]')
 await shown('[aria-label="Сводка по шлюзам"]')
 await button("Добавить","main")
 await accountItem("Пригласить шлюз")
 await shown('[role="dialog"]')
 assert.equal(await evaluate(()=>!!document.querySelector('[role="dialog"] input[name="password"]')),false)
 await button("Отмена",'[role="dialog"]')
 await capture("overview")
 await size(390)
 await capture("mobile")
 await size(1440)
 await section("nodes","Шлюзы")
 await textIn("main","Пригласить шлюз")
 await capture("nodes")
 await click('button[aria-label="Администратор, меню"]')
 await accountItem("Настройки")
 await heading("Настройки пользователя")
 await textIn("main","Настройки интерфейса")
 if(process.env.NETARO_DISPOSABLE==="yes"){
 for (const theme of ["dark","amber","modern","mono","light","system"]){
 await fill('main [role="combobox"][aria-label="Тема"]',theme)
 await wait(value=>localStorage.getItem("netaro-console-theme")===value&&(value==="system"||document.documentElement.dataset.theme===value),theme)
 }
 for (const cycle of ["h12","h23","auto"]){
 const start=await evaluate(()=>performance.timeOrigin)
 await fill('main [role="combobox"][aria-label="Формат времени"]',cycle)
 await wait((start,cycle)=>performance.timeOrigin!==start&&document.querySelector("main h1")&&localStorage.getItem("netaro-clock")===(cycle==="auto"?null:cycle),start,cycle)
 }
 for(const [label,language] of [["Язык интерфейса","en"],["Interface language","zh"],["界面语言","ru"]]){
 await fill('main [role="combobox"][aria-label="'+label+'"]',language)
 await wait(lang=>document.documentElement?.lang===lang&&!!document.querySelector("main h1"),language)
 }
 console.log("Language, theme and clock preferences PASS")
 }
 await button("Безопасность","main")
 await textIn("main","Добавить ключ")
 await textIn("main","Выключить WebAuthn")
 await checkAccessBadges(false)
 await button("Сессии","main")
 await textIn("main","Выйти")
 if(process.env.NETARO_SCREENSHOTS){
 await section("cluster","Настройки кластера")
 await button("Безопасность","main")
 await textIn("main","Сохранить правила входа")
 await capture("security")
 await button("HTTPS","main")
 await textIn("main","SHA-256")
 await capture("tls")
 await size(390)
 await capture("settings-mobile")
 await size(1440)
 }
 if(process.env.NETARO_DISPOSABLE==="yes")await protocolEditors({openTab, wait, evaluate, button, click, accountItem, textIn, shown, size, capture:process.env.NETARO_SCREENSHOTS?capture:undefined})
 await section("settings","Настройки шлюза")
 if(process.env.NETARO_DISPOSABLE==="yes"){
 const nameInput='main input[name="gateway-name"]'
 const currentName=()=>evaluate(()=>document.querySelector("main [data-details] dd span")?.textContent)
 await button("Переименовать","main")
 await shown(nameInput)
 const original=await evaluate(s=>document.querySelector(s).value,nameInput)
 await fill(nameInput,"Отменённое имя")
 await button("Отмена","main")
 await wait(s=>!document.querySelector(s),nameInput)
 assert.equal(await currentName(),original)
 await size(390)
 await button("Переименовать","main")
 await fill(nameInput,"я".repeat(65))
 await textIn("main","Имя шлюза не может быть длиннее")
 assert.equal(await evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true)
 const newName="Москва "+prefix
 await fill(nameInput,"  "+newName+"  ")
 await button("Сохранить","main")
 await textIn("main [data-details] dd",newName)
 assert.equal(await currentName(),newName)
 await size(1440)
 await section("nodes","Шлюзы")
 await textIn("main table",newName)
 await click("main [data-table-panel] [data-row-primary]")
 await heading(newName)
 await click('[data-resource-page] button[aria-haspopup="menu"]')
 await accountItem("Переименовать шлюз")
 await fill('[role="dialog"] input[name="name"]',prefix+"_gateway")
 await button("Сохранить",'[role="dialog"]')
 await heading(prefix+"_gateway")
 await button("Настройки","[data-resource-page]")
 await shown("main [data-details]")
 await section("settings","Настройки шлюза")
 await button("Переименовать","main")
 await fill(nameInput,"")
 await button("Сбросить имя","main")
 await wait(name=>document.querySelector("main [data-details] dd span")?.textContent===name,original)
 console.log("Gateway name cancellation, validation, mobile save, nodes and reset PASS")
 }
 await button("Резервные копии","main")
 await textIn("main","Создать копию шлюза")
 await section("users","Пользователи")
 if(process.env.NETARO_DISPOSABLE==="yes"){
 await openTab("settings/list-sources")
 await wait(()=>{const b=[...document.querySelectorAll("main button")].find(b=>b.textContent.includes("Обновление подписок ·"));if(!b)return false;b.click();return true})
 await shown('[role="dialog"] input[name="hours"]')
 await button("Отмена",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 await openTab("settings/diagnostics")
 await textIn("main","Обслуживание агента")
 assert.equal(await evaluate(()=>{
   const [service,agent]=document.querySelectorAll('#main [data-slot="card"]')
   return service?.textContent.includes("Применить правила") && !service.textContent.includes("При остановке агента") && agent?.textContent.includes("При остановке агента")
 }),true)
 await openTab("resources")
 await heading("Ресурсы шлюза")
 await fill('[data-host-history] [role="combobox"]',"3h")
 await textIn('[data-host-history] [role="combobox"]',"3 часа")
 await wait(()=>performance.getEntriesByType("resource").some(r=>r.name.includes("/console/metrics?")&&new URL(r.name).searchParams.get("range")==="3h"&&r.responseStatus===200))
 await fill('[data-host-history] [role="combobox"]',"6h")
 await textIn('[data-host-history] [role="combobox"]',"6 часов")
 await click('[data-host-history] [data-metric="memory"]')
 await shown('[data-host-history] [data-metric="memory"][aria-pressed="false"]')
 await shown('[data-host-history] [data-metric="cpu"][aria-pressed="true"]')
 await openTab("server/engine")
 await textIn("[data-engine-catalog] h3","AmneziaWG")
 assert.equal(await evaluate(()=>!!document.querySelector("[data-host-history]")),false)
 await textIn("[data-engine-catalog]","Серверы AmneziaWG")
 await textIn("[data-awg-kernel] h4","Модуль ядра")
 await textIn("[data-engine-catalog]","AmneziaWG Go")
 assert.equal(await evaluate(()=>[...document.querySelectorAll('[data-engine-catalog] [role="group"] button')].filter(b=>b.textContent.includes("AmneziaWG")).length),1)
 await click('[data-engine-catalog] [role="group"] button[aria-pressed="false"]')
 await wait(()=>!document.querySelector("[data-awg-kernel]"))
 await click('[data-engine-catalog] [role="group"] button:first-child')
 await shown("[data-awg-kernel]")
 await section("profiles","Профили")
 await textIn("main","Нет профилей")
 assert.deepEqual(await evaluate(()=>[...document.querySelectorAll('nav a[href="#/profiles"],nav a[href="#/clients"]')].map(a=>a.textContent.trim())),["Профили"])
 assert.ok(await evaluate(()=>{
   const empty=document.querySelector('#main [data-slot="empty"]')
   return empty?.querySelector("button") && empty.clientWidth >= document.querySelector("#main").clientWidth*0.85 && !document.querySelector("#main input")
 }))
 await button("Добавить сервер","main")
 await heading("VPN-сервер")
 await section("users","Пользователи")
 assert.equal(await evaluate(()=>!!document.querySelector('[role="dialog"]')),false)
 await button("Добавить пользователя")
 await textIn('[role="dialog"]',"На шлюзе нет VPN-сервера")
 for (const invalid of ["   ","я".repeat(65)]) {
 await fill('[role="dialog"] input[name="name"]',invalid)
 await button("Добавить",'[role="dialog"]')
 await textIn('[role="dialog"]',"Введите имя от 1 до 64 символов")
 }
 await fill('input[name="name"]',"Иван "+prefix)
 await button("Добавить",'[role="dialog"]')
 await textIn("main",prefix)
 await button("Добавить устройство")
 await fill('input[name="name"]',prefix+"_phone")
 await button("Применить",'[role="dialog"]')
 await textIn("main",prefix+"_phone")
 await section("server","VPN-сервер")
 await textIn("main","Добавьте первый VPN-сервер")
 assert.equal(await evaluate(()=>document.querySelector("main").innerText.includes("Настроить адреса")),false)
 await send("Network.setBlockedURLs",{urls:["*/console/state"]})
 try{
  await textIn("main [data-notice]","Нет связи с мастером")
  assert.equal(await evaluate(()=>document.querySelectorAll("main [data-notice]").length),1)
 }finally{
  await send("Network.setBlockedURLs",{urls:[]})
 }
 await button("Повторить","main")
 await wait(()=>!document.querySelector("main [data-notice]"))
 await button("DNS","main")
 await click('main input[aria-label="DNS через Netaro"]:not(:disabled)')
 await shown('[role="dialog"] input[name="dns"]')
 await textIn('[role="dialog"]',"После сохранения трафик по умолчанию пойдёт напрямую.")
 assert.equal(await evaluate(()=>document.querySelectorAll('[role="dialog"] input[name="id"]').length),0)
 await button("Отмена",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 await section("routing","Маршрутизация")
 const defaultExit='main [role="combobox"][aria-label="Выход по умолчанию"]'
 await textIn(defaultExit,"Напрямую")
 await textIn("main","По умолчанию трафик идёт напрямую.")
 await click(defaultExit)
 await shown('[role="option"][data-value="deny"]')
 assert.equal(await evaluate(()=>!!document.querySelector('[role="option"][data-value="balance"]')),false)
 await fill(defaultExit,"deny")
 await textIn('[role="dialog"]',"Блокировать")
 assert.equal(await evaluate(()=>!!document.querySelector('[role="dialog"] input[name="name"]')),false)
 await button("Отмена",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 await button("Добавить правило","main")
 assert.equal(await evaluate(()=>!!document.querySelector('[role="dialog"]')),false)
 await shown('[data-rule-editor] input[name="ruleName"]')
 await wait(()=>!document.querySelector('[data-rule-editor] input[name="dns"]'))
 await button("Указать адрес вручную",'[data-rule-editor]')
 await fill('[data-rule-editor] input[name="destination"]',"example.org")
 await button("Сохранить",'[data-rule-editor]')
 await textIn('[data-rule-editor] [role="alert"]',"Для доменных правил укажите основной DNS политики.")
 await fill('[data-rule-editor] input[name="dns"]',"192.168.1.1")
 await button("Сохранить",'[data-rule-editor]')
 await textIn('[data-rule-editor] [role="alert"]',"Укажите публичный IP-адрес основного DNS.")
 await fill('[data-rule-editor] input[name="dns"]',"")
 await fill('[data-rule-editor] input[name="destination"]',"192.0.2.0/24")
 await wait(()=>!document.querySelector('[data-rule-editor] input[name="dns"]'))
 await button("Лимиты","[data-rule-editor]")
 await textIn('[data-rule-editor]',"Лимит трафика, ГБ в месяц")
 await textIn('[data-rule-editor]',"Правило включено")
 await button("Отмена",'[data-rule-editor]')
 await wait(()=>!document.querySelector('[data-rule-editor]'))
 const strictSwitch=()=>evaluate(()=>[...document.querySelectorAll("main label")].find(el=>el.textContent.includes("Строгая маршрутизация")).click())
 await strictSwitch()
 await textIn('[role="dialog"]',"После сохранения трафик по умолчанию пойдёт напрямую.")
 assert.equal(await evaluate(()=>!!document.querySelector('[role="dialog"] input[name="rules"]')),false)
 await button("Отмена",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 console.log("Empty routing, DNS, engine and maintenance views PASS")
 await strictSwitch()
 await textIn('[role="dialog"]',"Строгая маршрутизация")
 await button("Включить",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 await shown("main details:has(input[name=ratekb]) summary")
 const strictState=on=>wait(value=>[...document.querySelectorAll("main label")].some(el=>el.textContent.includes("Строгая маршрутизация")&&el.querySelector("input:not(:disabled)")?.checked===value),on)
 await strictState(true)
 await button("Списки","main")
 await button("Добавить список","main")
 await fill('[role="dialog"] input[name="name"]',prefix+"_domain")
 await fill('[role="dialog"] textarea[name="entries"]',"example.org")
 await button("Сохранить",'[role="dialog"]')
 await textIn("main",prefix+"_domain")
 const domainID=await evaluate(async name=>(await (await window.netaroSession.request("/console/lists?summary")).json()).find(l=>l.Name===name).ID,prefix+"_domain")
 await button("Правила","main")
 await button("Добавить правило","main")
 await fill('[data-rule-editor] [aria-label="Добавить список"]',domainID)
 await textIn('[data-rule-editor]',"Динамические шаблоны DNS")
 await evaluate(()=>[...document.querySelectorAll("[data-rule-editor] label")].find(el=>el.textContent.includes("Динамические шаблоны DNS")).click())
 await wait(()=>!document.querySelector('[data-rule-editor] input[name="dns"]'))
 await button("Сохранить",'[data-rule-editor]')
 await textIn('[data-rule-editor] [role="alert"]',"Для доменных правил укажите основной DNS политики.")
 await fill('[data-rule-editor] input[name="dns"]',"1.1.1.1")
 assert.equal(await evaluate(()=>document.querySelector('[data-rule-editor] input[name="dns"]')?.value),"1.1.1.1")
 await button("Отмена",'[data-rule-editor]')
 await button("Списки","main")
 await button("Удалить","main")
 await button("Удалить",'[role="dialog"]')
 await wait(name=>!document.querySelector('[role="dialog"]')&&!document.querySelector("main").innerText.includes(name),prefix+"_domain")
 await section("server","VPN-сервер")
 await button("DNS","main")
 await button("Расширенные настройки DNS","main")
 await button("Популярные DNS",'[role="dialog"]')
 await click('[role="menuitem"][data-dns="172.29.172.254"]')
 await wait(()=>document.querySelector('input[name="dns"]').value==="172.29.172.254" && document.querySelector('input[name="transport"][value="dot"]').disabled && !document.querySelector('input[name="fallback"]').checked)
 await button("Применить",'[role="dialog"]')
 await textIn('[role="dialog"]',"Выберите выход AmneziaWG или WireGuard с установленным Amnezia DNS.")
 await button("Отменить",'[role="dialog"]')
 await fill('[role="dialog"] [role="combobox"][name="dnsexit"]',"direct")
 await fill('[role="dialog"] input[name="dns"]',"8.8.8.8")
 await click('[role="dialog"] input[name="fallback"]')
 await fill('[role="dialog"] input[name="dnsfallback"]',"1.1.1.1")
 for (const key of ["dnsredirect","dnshistory","clientdns"]) await click('[role="dialog"] input[name="'+key+'"]')
 await click('input[name="transport"][value="dot"]')
 await fill('input[name="dnstlsname"]',"dns.google")
 await fill('input[name="dnsttl"]',"25")
 await fill('input[name="dnstimeout"]',"800")
 await button("Применить",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 await textIn("main","8.8.8.8, 1.1.1.1")
 await textIn("main","Через входной шлюз")
 await textIn("main","История DNS")
 await button("Расширенные настройки DNS","main")
 await shown('[role="dialog"] input[name="dnsfallback"]')
 assert.equal(await evaluate(()=>document.querySelector('input[name="dnsfallback"]').value),"1.1.1.1")
 assert.equal(await evaluate(()=>["dnsredirect","dnshistory","clientdns"].every(key=>document.querySelector('[role="dialog"] input[name="'+key+'"]').checked)),true)
 assert.equal(await evaluate(()=>document.querySelector('input[name="dnstlsname"]').value),"dns.google")
 await shown('input[name="transport"][value="dot"]:checked')
 await button("Популярные DNS",'[role="dialog"]')
 await click('[role="menuitem"][data-dns="1.1.1.1"]')
 await wait(()=>document.querySelector('input[name="dnstlsname"]').value==="one.one.one.one")
 await click('input[name="transport"][value="doh"]')
 await wait(()=>document.querySelector('input[name="dnsfallbacktlsname"]').value==="cloudflare-dns.com")
 await button("Отменить",'[role="dialog"]')
 await wait(()=>["dns","dnsfallback","dnstlsname","dnsttl","dnstimeout"].map(key=>document.querySelector('input[name="'+key+'"]').value).join(",")==="8.8.8.8,1.1.1.1,dns.google,25,800")
 await click('input[name="transport"][value="udp"]')
 await wait(()=>document.querySelector('input[name="dnstlsname"]').disabled)
 await button("Популярные DNS",'[role="dialog"]')
 await click('[role="menuitem"][data-dns="77.88.8.8"]')
 await wait(()=>document.querySelector('input[name="transport"][value="doh"]').disabled)
 await button("Популярные DNS",'[role="dialog"]')
 await click('[role="menuitem"][data-dns="1.1.1.1"]')
 await click('input[name="transport"][value="doh"]')
 await wait(()=>document.querySelector('input[name="dnstlsname"]').value==="cloudflare-dns.com")
 // Undo must not apply a UDP/TCP-only preset over an encrypted transport.
 assert.equal(await evaluate(()=>[...document.querySelectorAll('[role="dialog"] button')].find(b=>b.textContent==="Отменить").disabled),true)
 await click('input[name="transport"][value="udp"]')
 await button("Отменить",'[role="dialog"]')
 await wait(()=>document.querySelector('input[name="dns"]').value==="77.88.8.8")
 await button("Популярные DNS",'[role="dialog"]')
 await click('[role="menuitem"][data-dns="1.1.1.1"]')
 await click('input[name="transport"][value="doh"]')
 await shown('input[name="dnsfallbacktlsname"]')
 await button("Популярные DNS",'[role="dialog"]')
 await click('[role="menuitem"][data-dns="9.9.9.9"]')
 await wait(()=>document.querySelector('input[name="dnsfallbacktlsname"]').value==="dns.quad9.net")
 await fill('input[name="dns"]',"8.8.4.4")
 await fill('input[name="dnstlsname"]',"dns.google")
 await fill('input[name="dnsfallback"]',"1.1.1.1")
 assert.equal(await evaluate(()=>document.querySelector('input[name="dnsfallbacktlsname"]').value),"")
 assert.equal(await evaluate(()=>document.querySelector('input[name="dnstlsname"]').value),"dns.google")
 await button("Применить",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 await textIn("main","8.8.4.4, 1.1.1.1")
 await section("routing","Маршрутизация")
 await strictState(true)
 await textIn(defaultExit,"Напрямую")
 await click("main details:has(input[name=ratekb]) summary")
 await fill('main input[name="ratekb"]',"1024")
 await button("Сохранить","main details")
 await wait(async()=> (await (await window.netaroSession.request("/console/state")).json())[0].Items.some(i=>i.Kind==="policy"&&i.RateKB===1024&&i.DNSExit==="direct"&&i.DNS==="8.8.4.4"&&i.DNSHTTPS&&i.Strict))
 for (const [mode,label] of [["deny","Блокировать"],["direct","Напрямую"]]) {
   await fill(defaultExit,mode)
   await textIn('[role="dialog"]',"Выход по умолчанию")
   await button("Применить",'[role="dialog"]')
   await wait(()=>!document.querySelector('[role="dialog"]'))
   await textIn(defaultExit,label)
   await wait(async direct=>(await (await window.netaroSession.request("/console/state")).json())[0].Items.some(i=>i.Kind==="policy"&&i.Direct===direct&&i.Strict&&i.DNSHTTPS&&!i.Rules?.length),mode==="direct")
 }
 await button("Добавить правило","main")
 await shown('[data-rule-editor] input[name="ruleName"]')
 await button("Указать адрес вручную",'[data-rule-editor]')
 await fill('[data-rule-editor] input[name="destination"]',"example.org")
 assert.equal(await evaluate(()=>!!document.querySelector('[data-rule-editor] input[name="dns"]')),false)
 await fill('[data-rule-editor] input[name="destination"]',"9.9.9.9/32")
 // Hold the refreshed state after the master accepts the change.
 await evaluate(()=>{
   const original=window.fetch
   const gate=new Promise(resolve=>{window.releaseRuleRefresh=()=>{window.fetch=original;resolve()}})
   window.fetch=async (url,init)=>{
     const response=await original(url,init)
     if(new URL(url,location.href).pathname.endsWith("/console/state"))await gate
     return response
   }
 })
 try {
   await button("Сохранить",'[data-rule-editor]')
   await textIn('[data-rule-editor]',"Правило сохранено")
   assert.equal(await evaluate(()=>document.querySelector('[data-rule-editor] button[type="submit"]').matches(":disabled")),true)
 } finally {
   await evaluate(()=>{window.releaseRuleRefresh();delete window.releaseRuleRefresh})
 }
 await wait(()=>!document.querySelector('[data-rule-editor]'))
 assert.equal(await evaluate(()=>document.querySelector("[data-route-row]")?.textContent.includes("9.9.9.9/32")),true)
 await button("9.9.9.9/32","main")
 await fill('[data-rule-editor] input[name="destination"]',"9.9.9.8/32")
 await fill('[data-rule-editor] [role="combobox"][name="exit"]',"direct")
 await button("Сохранить",'[data-rule-editor]')
 await wait(()=>!document.querySelector('[data-rule-editor]'))
 await textIn("[data-route-row]","9.9.9.8/32")
 await button("Добавить правило","main")
 await button("Указать адрес вручную",'[data-rule-editor]')
 await fill('[data-rule-editor] input[name="destination"]',"9.9.9.7/32")
 await fill('[data-rule-editor] [role="combobox"][name="exit"]',"deny")
 await button("Сохранить",'[data-rule-editor]')
 await wait(()=>document.querySelectorAll("[data-route-row]").length===2)
 await evaluate(()=>document.querySelector("[data-route-row] button[draggable=true]").dispatchEvent(new KeyboardEvent("keydown",{key:"ArrowDown",bubbles:true,cancelable:true})))
 await textIn("[data-route-row]","9.9.9.7/32")
 await wait(async()=> (await (await window.netaroSession.request("/console/state")).json())[0].Items.some(i=>i.Kind==="policy"&&i.Rules?.[0]?.Destination==="9.9.9.7/32"&&i.Rules[0].Exit==="deny"&&i.Rules[1]?.Destination==="9.9.9.8/32"&&i.Direct))
 await click('[data-route-row] button[aria-label="Удалить правило 1"]')
 await button("Удалить",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]')&&document.querySelectorAll("[data-route-row]").length===1)
 await textIn("[data-route-row]","9.9.9.8/32")
 await click('[data-route-row] button[aria-label="Удалить правило 1"]')
 await button("Удалить",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 await wait(async()=> (await (await window.netaroSession.request("/console/state")).json())[0].Items.some(i=>i.Kind==="policy"&&i.Direct&&i.Strict&&i.DNSHTTPS&&!i.Rules?.length))
 console.log("Single routing rule creation, edit and removal PASS")
 await button("Списки","main")
 await button("Каталог","main")
 await textIn("main","YouTube")
 for(const name of ["YouTube","Discord","Заблокированные ресурсы"]){
 await evaluate(name=>[...document.querySelectorAll('main [role="listitem"]')].find(el=>el.textContent.includes(name)).querySelector("button").click(),name)
 await shown('[role="dialog"] textarea[name="source"]')
 const input='[role="dialog"] input[name="name"]'
 assert.equal(await evaluate(s=>document.querySelector(s).value,input),name)
 const source=await evaluate(()=>document.querySelector('textarea[name="source"]').value)
 if(name==="YouTube")assert.match(source,/geosite\.dat#geosite:youtube$/)
 if(name==="Заблокированные ресурсы")assert.equal(source.split("\n").length,2)
 await fill(input,prefix+"_custom")
 assert.equal(await evaluate(s=>document.querySelector(s).value,input),prefix+"_custom")
 await button("Отмена",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 }
 await evaluate(()=>[...document.querySelectorAll('main button[aria-pressed]')].find(el=>el.textContent.trim()==="Списки").click())
 await button("Добавить список","main")
 await shown('[role="dialog"] input[name="name"]')
 assert.equal(await evaluate(()=>document.querySelector('[role="dialog"] input[name="name"]').value),"")
 await fill('[role="dialog"] input[name="name"]',prefix+"_list")
 await fill('[role="dialog"] textarea[name="entries"]',"8.8.8.8")
 await button("Сохранить",'[role="dialog"]')
 await textIn("main",prefix+"_list")
 await button("Изменить список","main")
 await fill('[role="dialog"] textarea[name="entries"]',"8.8.4.4")
 await button("Сохранить",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 await button("История версий","main")
 await click('[role="dialog"] summary')
 await textIn('[role="dialog"]',"8.8.8.8/32")
 await button("Восстановить",'[role="dialog"]')
 await button("Восстановить",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 await button("Правила","main")
 await button("Добавить правило","main")
 assert.equal(await evaluate(()=>!!document.querySelector('[role="dialog"]')),false)
 await fill('[data-rule-editor] input[name="ruleName"]',prefix+"_named")
 const listID=await evaluate(async name=>(await (await window.netaroSession.request("/console/lists?summary")).json()).find(l=>l.Name===name).ID,prefix+"_list")
 await fill('[data-rule-editor] [aria-label="Добавить список"]',listID)
 await textIn('[data-rule-editor]',prefix+"_list")
 await button("Лимиты","[data-rule-editor]")
 await fill('[data-rule-editor] input[name="monthly"]',"2.5")
 await fill('[data-rule-editor] input[name="download"]',"5")
 await fill('[data-rule-editor] input[name="upload"]',"3")
 await fill('[data-rule-editor] [role="combobox"][name="quotaAction"]',"deny")
 await button("Сохранить",'[data-rule-editor]')
 await wait(()=>!document.querySelector('[data-rule-editor]'))
 await button(prefix+"_named","main")
 await textIn('[data-rule-editor]',prefix+"_list")
 assert.equal(await evaluate(()=>document.querySelector('input[name="monthly"]').value),"2.5")
 await wait(async id=> (await (await window.netaroSession.request("/console/state")).json())[0].Items.some(i=>i.Kind==="policy"&&Object.values(i.RuleSets??{}).some(s=>s.MonthlyBytes===2500000000&&s.Block&&s.Upload===375000&&s.Download===625000&&s.Lists?.[0]?.ID===id&&s.Lists[0].Updated>0&&!s.Targets.length)),listID)
 await button("Отмена","[data-rule-editor]")
 for(const on of [false,true]){
   await strictSwitch()
   await strictState(on)
   assert.equal(await evaluate(()=>!!document.querySelector('[role="dialog"]')),false)
   await wait(async value=>(await (await window.netaroSession.request("/console/state")).json())[0].Items.some(i=>i.Kind==="policy"&&!!i.Strict===value&&i.RateKB===1024&&i.DNSHTTPS&&Object.values(i.RuleSets??{}).some(s=>s.MonthlyBytes===2500000000&&s.Block)),on)
 }
 console.log("Strict routing preserves rule sets, DNS and client limits without opening the legacy editor PASS")
 const toggleRule='[data-route-row] input[role="switch"]'
 for(const enabled of [false,true]){
   await click(toggleRule)
   await wait(on=>document.querySelector('[data-route-row] input[role="switch"]')?.checked===on,enabled)
   await wait(async (on,id)=>(await (await window.netaroSession.request("/console/state")).json())[0].Items.some(i=>i.Kind==="policy"&&Object.values(i.RuleSets??{}).some(s=>!!s.Disabled!==on&&s.MonthlyBytes===2500000000&&s.Block&&s.Upload===375000&&s.Download===625000&&s.Lists?.[0]?.ID===id&&s.Lists[0].Updated>0&&!s.Targets.length)),enabled,listID)
 }
 await click('[data-route-row] button[aria-label="Удалить правило 1"]')
 await button("Удалить",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 console.log("List-backed named rule and shared limits PASS")
 await button("Списки","main")
 await button("Каталог","main")
 await button("Готовые сценарии","main")
 await button("По сервисам","main")
 await wait(id=>{const el=[...document.querySelectorAll('[role="dialog"] label')].find(l=>l.textContent.trim()===id);if(!el)return false;el.click();return true},prefix+"_list")
 await button("Проверить",'[role="dialog"]')
 await textIn('[role="dialog"] pre',prefix+"_list → ")
 await button("Закрыть",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 await evaluate(()=>[...document.querySelectorAll('main button[aria-pressed]')].find(el=>el.textContent.trim()==="Списки").click())
 await button("Добавить правила","main")
 await textIn('[role="dialog"]',"8.8.8.8/32")
 await button("Применить",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 await button("Правила","main")
 await textIn("[data-route-row]",prefix+"_list")
 await button("Проверка маршрута","main")
 await fill("#trace-address","8.8.8.8")
 await button("Проверить маршрут","main")
 await textIn('form:has(#trace-address) [role="status"] li',"8.8.8.8/32")
 }
 for(const [key,label] of [["profiles","Профили"],["traffic","Трафик"],["resources","Ресурсы шлюза"],["events","Журнал"],["settings","Настройки шлюза"],["server","VPN-сервер"]]) await section(key,label)
 if(process.env.NETARO_TEST_WG==="yes"&&process.env.NETARO_DISPOSABLE==="yes"){
 await button("Добавить сервер")
 await accountItem("WireGuard")
 await fill('input[name="name"]',prefix+"_wg")
 await fill('input[name="address"]',"10.77.0.1/24")
 await fill('input[name="endpoint"]',"198.18.5.2")
 assert.equal(await evaluate(()=>document.querySelector('input[name="port"]').value),"51820")
 await fill('input[name="port"]',"51111")
 await button("Применить",'[role="dialog"]')
 await textIn("main",prefix+"_wg")
 await button("Защита сервера","main")
 await textIn("main","Применить с автооткатом")
 await textIn("main","Параметры защиты")
 await textIn('[data-vpn-port="51111"]',"51111/UDP")
 await textIn('[data-vpn-port="51111"]',prefix+"_wg")
 await textIn('[data-vpn-port="51111"]',"Неактивно")
 await button("Базовая","main")
 await textIn('[data-vpn-port="51111"]',"Разрешить")
 await textIn("main","Предпросмотр. Защита включится после применения настроек.")
 await button("Добавить правило","main")
 await fill('[data-protection-rule] input[id^="protection-port-"]',"51111")
 await fill('[data-protection-rule] [id^="protection-protocol-"][role="combobox"]',"udp")
 await textIn("[data-protection-rule]","автоматическое правило сработает раньше")
 await button("Отмена","main")
 await textIn('[data-vpn-port="51111"]',"Неактивно")
 // The disposable gateway has nftables but no system journal.
 const hostAction=async label=>{
   await button(label,"main")
   await button("Подтвердить",'[role="dialog"]')
   await wait(()=>!document.querySelector('[role="dialog"]'))
 }
 await fill("#protection-PanelPort","22")
 await button("Применить с автооткатом","main")
 await button("Подтвердить",'[role="dialog"]')
 await textIn('[role="dialog"]',"Мастер отклонил правила защиты")
 await button("Отмена",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 await button("Отмена","main")
 await button("Базовая","main")
 await hostAction("Применить с автооткатом")
 await textIn("main","Ошибка применения защиты")
 assert.equal(await evaluate(()=>document.querySelector("main").textContent.includes("Доступ проверен")),false)
 for(const finish of ["Откатить","Доступ проверен"]){
   await button("Базовая","main")
   await click('main input[aria-label="Автоблокировка SSH"]:checked')
   await hostAction("Применить с автооткатом")
   await textIn("main","Доступ проверен")
   await hostAction(finish)
   await wait(()=>!document.querySelector("main").textContent.includes("Доступ проверен"))
   await wait(async enabled=>{
     const [g]=await (await window.netaroSession.request("/console/state")).json()
     const f=g.Summary.Firewall
     return !f.Trial && !f.Deadline && f.Current.Enabled===enabled && !f.Failed
   },finish==="Доступ проверен")
 }
 console.log("Host protection trial, rollback and confirmation PASS")
 await click('main input[aria-label="Принимать вход только из указанных сетей VPN"]:not(:disabled)')
 await shown('[role="dialog"] input[name="vpn"]')
 await button("Отмена",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 await textIn("main","Доверенные IP и CIDR через запятую")
 await openTab("cluster/templates")
 await textIn("main","Управлять списками сетей")
 assert.equal(await evaluate(()=>document.querySelector("main").innerText.includes("Добавить список")),false)
 await button("Применить шаблон","main")
 await click('[role="dialog"] button[role="checkbox"]')
 await button("Применить",'[role="dialog"]')
 await textIn('[role="dialog"]',"Мастер принял изменение")
 await button("Закрыть",'[role="dialog"]')
 await textIn("main","8.8.8.8/32")
 await section("users","Пользователи")
 await button("Добавить пользователя")
 const issueToggle='[role="dialog"] button[role="checkbox"]'
 await shown(issueToggle+'[aria-checked="true"]')
 await shown('[role="dialog"] input[name="devicename"]')
 await shown('[role="dialog"] input[name="profilename"]')
 await shown('[role="dialog"] [role="combobox"][name="instance"]')
 await click(issueToggle)
 await wait(()=>!document.querySelector('[role="dialog"] input[name="devicename"]')?.getClientRects().length)
 await button("Отмена",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 await section("profiles","Профили")
 await textIn("#main [data-slot=empty]","Выдать профиль")
 await button("Выдать профиль","main")
 await textIn('[role="dialog"]',"Имя профиля")
 const existingAccount=await evaluate(async prefix=>{
 const [g]=await (await window.netaroSession.request("/console/state")).json()
 return g.Accounts.find(a=>a.Name.includes(prefix)&&a.Device)
 },prefix)
 await fill('[role="dialog"] [role="combobox"][name="owner"]',existingAccount.User)
 await fill('[role="dialog"] [role="combobox"][name="device"]',existingAccount.Device)
 await fill('input[name="name"]',prefix+"_client")
 await fill('input[name="address"]',"10.77.0.2")
 await textIn('[role="dialog"]',prefix+"_phone")
 await textIn('[role="dialog"]',prefix+"_client")
 await button("Выдать профиль",'[role="dialog"]')
 await textIn("main",prefix+"_client")
 const ids=await evaluate(async prefix=>{
 const [g]=await (await window.netaroSession.request("/console/state")).json()
 const account=g.Accounts.find(a=>a.Name.includes(prefix)&&a.Device)
 const policy=g.Items.find(i=>i.Kind==="policy")
 if (!policy.DNSHTTPS||policy.DNSTLS||policy.DNSTLSName!=="dns.google")throw Error("DNS transport did not persist")
 return [g.ID,account.User,account.Device,policy.ID,...g.Items.filter(i=>g.Names[i.ID]?.startsWith(prefix)).map(i=>i.ID)]
 },prefix)
 assert.ok(ids.length>=6)
 for(const id of ids)assert.match(id,/^[a-f0-9]{8}-[a-f0-9]{4}-7[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/)
 console.log("UUIDv7, named resources, DoT and DoH settings PASS")
 await shown('form[action="/export"] button[value="file"]')
 await checkDownload('form[action="/export"] button[value="file"]','/export')
 await shown('form[action="/export"] button[value="qr"]')
 await wait(()=>location.hash.startsWith("#/profiles/"))
 await textIn("main","Средняя скорость")
 // Keep profile credentials out of the system clipboard and test logs.
 await evaluate(()=>{
   Object.defineProperty(navigator,"clipboard",{configurable:true,value:{
     async write([item]){
       const link=await (await item.getType("text/plain")).text()
       window.copiedVPN=/^vpn:\/\/[A-Za-z0-9_-]+={0,2}$/.test(link)
     }
   }})
 })
 try{
   await button("Копировать ссылку vpn://",'form[action="/export"]')
   await wait(()=>window.copiedVPN!==undefined)
   assert.equal(await evaluate(()=>window.copiedVPN),true)
 }finally{
   await evaluate(()=>{
     delete navigator.clipboard
     delete window.copiedVPN
   })
 }
 await click('form[action="/export"] button[value="qr"]')
 await wait(()=>{
   const qr=document.querySelector('[role="dialog"] canvas[role="img"][aria-label="QR-код профиля подключения"]')
   if(!qr?.getClientRects().length || qr.width!==qr.height) return false
   // Verify that the export was drawn without sending credential pixels to the test runner.
   const pixels=qr.getContext("2d").getImageData(0,0,qr.width,qr.height).data
   let dark=0, light=0
   for(let i=0;i<pixels.length;i+=4){
     if(pixels[i+3]!==255) continue
     if(pixels[i]===0) dark++
     if(pixels[i]===255) light++
   }
   return dark>qr.width && light>qr.width
 })
 await click('[role="dialog"] button[aria-label="Увеличить QR-код"]')
 await shown('[role="dialog"] button[aria-label="Уменьшить QR-код"]')
 await button("Закрыть",'[role="dialog"]')
 await button("Профили","main")
 await wait(()=>location.hash==="#/profiles")
 await shown("main input[placeholder]")
 assert.equal(await evaluate(()=>document.querySelector("main input[placeholder]").value),"")
 await openTab("users/missing-record")
 await textIn("main","Запись не найдена")
 assert.equal(await evaluate(()=>document.querySelector("main").innerText.includes("Отключить пользователя")),false)
 await button("Назад","main")
 await textIn("main",prefix+"_phone")
 await fill("main input[placeholder]",prefix+"_phone")
 await wait(name=>{
   const link=[...document.querySelectorAll("main [data-access-key]")].find(b=>b.textContent===name)
   if(!link)return false
   link.focus()
   link.click()
   return true
 },prefix+"_client")
 await heading("Профили")
 await textIn("main","Средняя скорость")
 await evaluate(()=>history.back())
 await heading("Пользователи")
 await wait(name=>document.querySelector("main input[placeholder]")?.value===name+"_phone"&&document.activeElement?.textContent===name+"_client",prefix)
 await fill("main input[placeholder]","")
 console.log("Missing record, list query and focus restoration PASS")
 const beforeTraffic=metricsRequests
 await evaluate(()=>performance.clearResourceTimings())
 await section("traffic","Трафик")
 await textIn("main","Средняя скорость")
 await textIn("main","Ресурсы шлюза")
 const toggleResources='main label:has(input[name="show-resources"])'
 await wait(()=>performance.getEntriesByType("resource").some(r=>r.name.includes("/console/traffic?")))
 assert.equal(metricsRequests,beforeTraffic)
 assert.equal(await evaluate(()=>!!document.querySelector("[data-host-history]")),false)
 await click(toggleResources)
 await shown("[data-host-history]")
 const period=async (value,endpoint="metrics")=>{
 await evaluate(()=>performance.clearResourceTimings())
 const picker='.traffic-range-select [role="combobox"]'
 if(await evaluate(s=>!!document.querySelector(s)?.getClientRects().length,picker))await fill(picker,value)
 else await button(value,"main")
 await wait((v,path)=>performance.getEntriesByType("resource").some(r=>r.name.includes("/console/"+path+"?")&&new URL(r.name).searchParams.get("range")===v),value,endpoint)
 }
 await period("3h")
 await wait(()=>["traffic","metrics"].every(path=>performance.getEntriesByType("resource").some(r=>r.name.includes("/console/"+path+"?")&&new URL(r.name).searchParams.get("range")==="3h"&&r.responseStatus===200)))
 await textIn("[data-host-history]","3 часа")
 await shown("[data-host-history] svg.recharts-surface")
 await period("3mo")
 await textIn("main","Ресурсы шлюза")
 await period("7d")
 await click('[data-host-history] button[data-metric="latency"]')
 for(const key of ["cpu","memory","latency"]){
 await shown(`[data-host-history] [data-metric="${key}"][aria-pressed="true"]`)
 }
 await click('[data-host-history] button[data-metric="cpu"]')
 await shown('[data-host-history] [data-metric="cpu"][aria-pressed="false"]')
 await shown('[data-host-history] [data-metric="latency"][aria-pressed="true"]')
 await shown('[data-host-history] svg.recharts-surface')
 await click(toggleResources)
 await wait(()=>!document.querySelector("[data-host-history]"))
 const afterHide=metricsRequests
 await period("3mo","traffic")
 assert.equal(metricsRequests,afterHide)
 console.log("Gateway resources toggle, request suppression and shared 3h range PASS")
 await section("events","Журнал")
 await textIn("main",prefix+"_client")
 await section("settings","Настройки шлюза")
 await button("Обслуживание","main")
 await button("Проверить сеть","main")
 assert.equal(await evaluate(()=>!!document.querySelector('[role="dialog"] input[name="password"]')),false)

 await shown('[data-diagnostic="ruleset"]')
 await click('[data-diagnostic="ruleset"]')
 await textIn('[role="dialog"]',"chain secure_dns")
 console.log("Agent installed secure DNS redirects PASS")
 await button("Закрыть",'[role="dialog"]')
 // Bulk assignment is only available with more than one policy.
 const stamp = Date.now().toString(16).padStart(12,"0")
 const secondaryID = stamp.slice(0,8)+"-"+stamp.slice(8)+"-7"+randomUUID().slice(15)
 const extraPolicy = async action => {
   const status = await evaluate(async (action,id)=>{
     const [g]=await (await window.netaroSession.request("/console/state")).json()
     const Resource=action==="create"?{ID:id,Kind:"policy",Direct:true}:{ID:id}
     return (await window.netaroSession.request("/api",{
       method:"POST", headers:{"Content-Type":"application/json"},
       body:JSON.stringify({Gateway:g.ID,Revision:g.Revision,Action:action,Resource})
     })).status
   },action,secondaryID)
   assert.equal(status,204)
 }
 await openTab("routing")
 const policyPicker = 'main [role="combobox"][aria-label="Политика"]'
 await extraPolicy("create")
 await shown(policyPicker)
 await walk({size, openTab, wait, evaluate, button, fill, accountItem, textIn, send, prefix})
 await openTab("routing")
 await shown(policyPicker)
 await extraPolicy("delete")
 await wait(selector=>!document.querySelector(selector),policyPicker)
 await section("cluster","Настройки кластера")
 await button("HTTPS","main")
 await textIn("main","SHA-256")
 assert.equal(await evaluate(()=>!!document.querySelector('a[download][href="/console/certificate"]')),false)
 await button("API и интеграции","main")
 await textIn("main","Создать ключ API")
 await button("Обслуживание","main")
 await textIn("main","Проверить версию Netaro")
 if(process.env.NETARO_LIVE_RELEASE==="yes"){
 await button("Проверить версию Netaro","main")
 await wait(()=>!!document.querySelector('main a[href^="https://github.com/wireguild/netaro/releases/tag/"]'))
 assert.ok(responses.some(r=>r.path==="/console/maintenance"&&r.status===204))
 console.log("Public GitHub release through the console PASS")
 }
 if(process.env.NETARO_TEST_BUNDLE==="yes"){
 const result=await evaluate(async ()=>{
 for(let retry=0;retry<23;retry++){
 const response=await window.netaroSession.request("/console/backup",{method:"POST",body:new URLSearchParams({delivery:"cluster"})})
 if(response.status===409){await new Promise(resolve=>setTimeout(resolve,2000));continue}
 if(!response.ok||response.headers.get("content-type")!=="application/zip")return "download "+response.status
 const data=new FormData()
 data.append("bundle",await response.blob(),"netaro.zip")
 const recovered=await window.netaroSession.request("/console/recover",{method:"POST",body:data})
 if(!recovered.ok)return "restore "+recovered.status
 const {Report}=await recovered.json()
 return Report.endsWith("complete=true\n")&&Report.includes(" applied=")?"complete":"missing gateway"
 }
 return "no current gateway backup"
 })
 assert.equal(result,"complete")
 console.log("Cluster ZIP download and recovery PASS")
 }
 await button("Журнал безопасности","main")
 await textIn("main","admin.login")
 await button("Шаблоны защиты","main")
 await button("Создать шаблон","main")
 await button("Сохранить шаблон","main")
 await fill('[role="dialog"] input[name="name"]',prefix+"_host")
 await button("Сохранить шаблон",'[role="dialog"]')
 await textIn("main",prefix+"_host")
 await button("Безопасность","main")
 await textIn("main","Сохранить правила входа")
 assert.equal(await evaluate(()=>document.querySelector("main").textContent.includes("Активные сессии")),false)
 await section("overview","Обзор сети")
 await shown('[data-map-node="client"]')
 }
 if(process.env.NETARO_SCREENSHOTS&&process.env.NETARO_DISPOSABLE!=="yes"){
 await button("Добавить сервер")
 await wait(()=>{
   const rows=[...document.querySelectorAll('[role="menuitem"]')]
   if(rows.some(row=>row.textContent.trim()==="AmneziaWG 3.1"))return true
   const group=rows.find(row=>row.textContent.trim()==="AmneziaWG")
   if(!group)return false
   group.focus()
   group.dispatchEvent(new KeyboardEvent("keydown",{bubbles:true,key:"ArrowRight",cancelable:true}))
   return true
 })
 await accountItem("AmneziaWG 3.1")
 await shown('[role="dialog"]')
 await capture("server")
 assert.equal(await evaluate(async()=> (await window.netaroSession.request("/console/security",{method:"POST",body:new URLSearchParams({action:"logout"})})).status),204)
 }
 if(process.env.NETARO_DISPOSABLE==="yes"){
 // Verify the live listener before installing rules that fence the test tunnel.
 if(process.env.NETARO_TEST_WG==="yes"){
 await section("server","VPN-сервер")
 await textIn("main","198.18.5.2:51111")
 const serverPanel = '[data-resource-page]'
 assert.equal(await evaluate(()=>document.querySelector("main").innerText.split("198.18.5.2:51111").length-1),1)
 await click("main [data-table-panel] code")
 await textIn(serverPanel,"198.18.5.2:51111")
 await button("Настройки",serverPanel)
 await click(serverPanel+' button[aria-label="Изменить порт"]')
 await fill('[role="dialog"] input[name="port"]',"51112")
 await button("Применить",'[role="dialog"]')
 await textIn(serverPanel,"198.18.5.2:51112")
 await button(prefix+"_wg",serverPanel)
 await textIn(serverPanel,"Работает")
 for (const label of ["Перезапустить сервер","Повторить применение"]) {
   await click(serverPanel+' button[aria-haspopup="menu"]')
   await accountItem(label)
   await button(label,'[role="dialog"]')
   await wait(()=>!document.querySelector('[role="dialog"]'))
   if(label==="Перезапустить сервер") {
     await wait(async()=>{
       const [g]=await (await window.netaroSession.request("/console/state")).json()
       return g.Jobs.some(j=>j.Kind==="restart"&&j.Result==="done")
     })
   } else {
     // Retry creates a new revision. The old "running" label can still be
     // visible while the console refreshes and the agent applies it.
     const generation=await wait(async()=>{
       const [g]=await (await window.netaroSession.request("/console/state")).json()
       return !g.Stale && g.Report.Applied===g.Revision &&
         g.Items.find(i=>i.Kind==="wireguard"&&i.Port===51112)?.Generation
     })
     await textIn(serverPanel,generation+" / "+generation)
   }
   await textIn(serverPanel,"Работает")
 }
 await click(serverPanel+' button[aria-haspopup="menu"]')
 await accountItem("Остановить")
 await button("Остановить",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 await button("Настройки",serverPanel)
 await click(serverPanel+' button[aria-label="Настроить подключения"]:enabled')
 await shown('[role="dialog"] input[name="endpoint"]')
 assert.equal(await evaluate(()=>document.querySelector('[role="dialog"] input[name="endpoint"]').value),"198.18.5.2")
 await fill('[role="dialog"] input[name="endpoint"]',"198.18.5.3")
 await button("Применить",'[role="dialog"]')
 await textIn(serverPanel,"198.18.5.3")
 await shown(serverPanel+' button[aria-label="Настроить подключения"]:enabled')
 await click(serverPanel+' button[aria-label="Настроить IPv6"]:enabled')
 const tunnel6='[role="dialog"] input[name="address6"]'
 await shown(tunnel6)
 const original6=await evaluate(selector=>document.querySelector(selector).value,tunnel6)
 await fill(tunnel6,"fd77:1234:5678::1/64")
 await button("Применить",'[role="dialog"]')
 await wait(async()=>{
   const [g]=await (await window.netaroSession.request("/console/state")).json()
   return g.Items.some(i=>i.Kind==="profile"&&i.Address6==="fd77:1234:5678::2")
 })
 await button(prefix+"_wg",serverPanel)
 await textIn(serverPanel,"fd77:1234:5678::1/64")
 await button("Настройки",serverPanel)
 await click(serverPanel+' button[aria-label="Настроить IPv6"]:enabled')
 await fill(tunnel6,original6)
 await button("Применить",'[role="dialog"]')
 await wait(async original=>{
   const [g]=await (await window.netaroSession.request("/console/state")).json()
   return g.Items.some(i=>i.Kind==="wireguard"&&(i.Address6||"")===original)
 },original6)
 await shown(serverPanel+' button[aria-label="Настроить подключения"]:enabled')
 await button(prefix+"_wg",serverPanel)
 for(const label of ["Запустить","Остановить"]){
   await click(serverPanel+' button[aria-haspopup="menu"]')
   await accountItem(label)
   await button(label,'[role="dialog"]')
   await wait(()=>!document.querySelector('[role="dialog"]'))
   await textIn(serverPanel,label==="Запустить"?"Работает":"Остановлен")
 }
 console.log("Server IPv6 migration, restore and start/stop PASS")
 await button("VPN-сервер",serverPanel)
 await textIn("main [data-table-panel]","198.18.5.3")
 console.log("Server port, restart, retry, stop and listener editor PASS")
 await checkAccessChanges({wait, button, accountItem, section, textIn, prefix})
 }
 // The isolated lab has no public DNS. Exercise dynamic routes after the
 // WireGuard transfer, since unresolved rules must fence active profiles.
 await section("routing","Маршрутизация")
 await button("Списки","main")
 await button("Добавить список","main")
 await fill('[role="dialog"] input[name="name"]',prefix+"_patterns")
 await fill('[role="dialog"] textarea[name="entries"]',"domain:example.org\nkeyword:docs")
 await button("Сохранить",'[role="dialog"]')
 await textIn("main",prefix+"_patterns")
 await evaluate(id=>[...document.querySelectorAll("main strong")].find(el=>el.textContent===id).parentElement.parentElement.querySelector("button:last-child").click(),prefix+"_patterns")
 await textIn('[role="dialog"]',"Динамические шаблоны DNS")
 await button("Проверить",'[role="dialog"]')
 await textIn('[role="dialog"]',"domain:example.org")
 await button("Добавить правила",'[role="dialog"]')
 await textIn('[role="dialog"]',"keyword:docs")
 await button("Применить",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 await button("Правила","main")
 await textIn("[data-route-row]",prefix+"_patterns")
 console.log("Published dynamic templates PASS")
 await button("Списки","main")
 await textIn("main",prefix+"_patterns")
 await evaluate(id=>[...document.querySelectorAll("main strong")].find(el=>el.textContent===id).parentElement.parentElement.querySelector("button:last-child").click(),prefix+"_patterns")
 await click('[role="dialog"] input[name="dynamic"]')
 await fill('[role="dialog"] textarea[name="names"]',"www.example.org\ndocs.example.net")
 await button("Проверить",'[role="dialog"]')
 await textIn('[role="dialog"]',"docs.example.net")
 await button("Добавить правила",'[role="dialog"]')
 await textIn('[role="dialog"]',"www.example.org")
 await button("Применить",'[role="dialog"]')
 await wait(()=>!document.querySelector('[role="dialog"]'))
 await button("Правила","main")
 await textIn("[data-route-row]",prefix+"_patterns")
 await wait(async name=>(await (await window.netaroSession.request("/console/state")).json())[0].Items.some(i=>Object.values(i.RuleSets??{}).some(s=>s.Lists?.some(l=>l.Name===name&&l.Static&&l.Names.includes("docs.example.net")))),prefix+"_patterns")
 if(process.env.NETARO_TEST_WG==="yes"&&process.env.NETARO_DISPOSABLE==="yes"){
 await resourceLifecycle({wait, button, accountItem, openTab, textIn, fill, prefix, evaluate, send})
 }
 await send("WebAuthn.enable")
 const {authenticatorId}=await send("WebAuthn.addVirtualAuthenticator",{options:{
   protocol:"ctap2",transport:"usb",hasResidentKey:true,hasUserVerification:true,
   isUserVerified:true,automaticPresenceSimulation:true,
 }})
 await click('button[aria-label="Администратор, меню"]')
 await accountItem("Настройки")
 await heading("Настройки пользователя")
 await button("Безопасность","main")
 await button("Добавить ключ","main")
 await fill('[role="dialog"] input[name="name"]',prefix+"_key")
 await button("Зарегистрировать",'[role="dialog"]')
 await textIn("main",prefix+"_key")
 await openTab("account/sessions")
 await button("Выйти","main")
 await heading("Вход в Netaro")
 await button("Войти с ключом доступа")
 await heading("Обзор сети")
 const {credentials}=await send("WebAuthn.getCredentials",{authenticatorId})
 assert.ok(credentials.length===1 && credentials[0].signCount>0)
 console.log("Chrome WebAuthn registration and sign-in PASS")
 await openTab("account/access")
 await button("Изменить пароль")
 const dialog='[role="dialog"]'
 const next=await wait(()=>document.querySelector('[role="dialog"] input[readonly]')?.value)
 await fill(dialog+' input[name="password"]',password)
 await fill(dialog+' input[name="confirm"]',next)
 await button("Сменить пароль",dialog)
 await heading("Вход в Netaro")
 await fill('input[name="password"]',next)
 await button("Войти")
 await heading("Обзор сети")
 await openTab("account/access")
 await button("Подключить TOTP")
 const seed=await wait(()=>document.querySelector('[role="dialog"] code')?.textContent)
 const phase=Date.now()%30000
 if(phase<1500||phase>26000)await new Promise(resolve=>setTimeout(resolve,phase<1500?1600:32000-phase))
 await fill(dialog+' input[name="code"]',totp(seed,-1))
 await button("Включить TOTP",dialog)
 await heading("Вход в Netaro")
 await fill('input[name="password"]',next)
 await button("Войти")
 await fill('input[name="code"]',totp(seed))
 await button("Войти")
 await heading("Обзор сети")
 await openTab("account/access")
 await textIn("main","Отключить TOTP")
 await checkAccessBadges(true)
 console.log("TOTP and passkey status badges PASS")
 if(process.env.NETARO_DISPOSABLE==="yes"){
   await openTab("nodes")
   await click('#main[data-page="nodes"] [data-row-primary]')
   await click('[data-resource-page] button[aria-haspopup="menu"]')
   await accountItem("Исключить шлюз")
   await button("Исключить шлюз без подтверждения остановки",dialog)
   await wait(async()=> (await (await window.netaroSession.request("/console/state")).json()).length===0)
   console.log("Disposable gateway exclusion PASS")
 }
 await openTab("account/sessions")
 await button("Выйти","main")
 await heading("Вход в Netaro")
 assert.equal(await evaluate(async()=> (await window.netaroSession.request("/console/state")).status),401)
 }
 assert.deepEqual(errors,[])
 console.log("Console navigation, responsive layout and forms PASS")
 }
} finally {
 if(errors.length)console.error(errors)
 // Chrome can close the target socket before acknowledging Page.close.
 if (socket.readyState === WebSocket.OPEN) {
   await send("Page.close").catch(error => {
     if (socket.readyState !== WebSocket.CLOSED) throw error;
   });
 }
 socket.close()
}
