// Offline WebKit smoke test. Every API call is served by the stub below.
import Cocoa
import WebKit
let app = NSApplication.shared
app.setActivationPolicy(.prohibited)
let dir = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
let html = try String(contentsOf: dir.appendingPathComponent("build/SplitProxy.app/Contents/Resources/ui/index.html"), encoding: .utf8)
let test = #"""
let errors=[];
window.addEventListener('error',e=>{ if (e.message) errors.push(e.message) });
window.addEventListener('unhandledrejection',e=>errors.push(String(e.reason)));
const appPath='/Applications/One.app';
const extra='/Applications/Two.app';
const names=['JP 01','HK,02','US 03'];
const group='🇭🇰 香港 · 自动';
const targets=['自动优选',group,...names];
let assigned={}, selected=[appPath,extra], sig=1;
const state={enabled:true,service:'Wi-Fi'};
const payloads = {
 '/api/settings':{settings:{routingMode:'whitelist',mixedPort:7897,cliPort:7898,favorites:['JP 01']},sysproxy:state},
 '/api/mihomo/proxies':{proxies:{'代理出口':{type:'Selector',all:targets,now:'JP 01'},'自动优选':{type:'Selector',all:names,now:'JP 01'},[group]:{type:'Selector',all:['HK,02'],now:'HK,02'},'JP 01':{type:'Shadowsocks'},'HK,02':{type:'Shadowsocks'},'US 03':{type:'Shadowsocks'}}},
 '/api/profiles':{profiles:[]},
 '/api/rules':{rules:[],builtinDirect:[],bypassDirect:[]},
 '/api/selection':{revision:'first',samples:{},active:{}},
 '/api/mihomo/connections':{connections:[]},
 '/api/routes/recent':{entries:[{time:1777100000,app:'One',process:'worker',port:7898,reason:'parent',target:'HK,02'}]}
};
let delayCalls=0, suspend=false;
const series={'JP 01':[90,800,80],'HK,02':[110,0,130],'US 03':[0,0,0]};
window.fetch = async (path,opts={}) => {
 if (path.includes('/delay?')) {
   if(opts.headers['X-SplitProxy-Revision']!==payloads['/api/selection'].revision) throw Error('stale revision');
   if(opts.cache!=='no-store') throw Error('cached request');
   delayCalls++;
   if(suspend) return new Promise((resolve,reject)=>opts.signal.addEventListener('abort',()=>reject(Error('cancelled'))));
   const name=decodeURIComponent(path.split('/proxies/')[1].split('/delay')[0]);
   const delay=series[name].shift()??40;
   return new Response(JSON.stringify({delay}),{status:delay?200:504});
 }
 let result=payloads[path] || {};
 if(path==='/api/apps') {
  if(opts.body) {
   const input=JSON.parse(opts.body);
   if(input.profileId!=="demo") throw Error("profile id");
   assigned=input.routes; selected=input.apps; sig++;
   result={apps:selected,count:selected.length,routes:assigned,sysproxy:state};
  } else result={apps:[{path:appPath,name:'One'},{path:extra,name:'Two'}],selected,targets,routes:assigned,fingerprint:String(sig),sysproxy:state,profileId:"demo"};
 }
 return new Response(JSON.stringify(result),{status:200,headers:{'Content-Type':'application/json'}});
};
window.addEventListener('load',async()=>{
 const by=id=>document.getElementById(id);
 const assert=(value,msg)=>{if(!value) throw Error(msg)};
 const send=message=>window.webkit.messageHandlers.test.postMessage(message);
 const sleep=()=>new Promise(r=>setTimeout(r,180));
 try{
 await sleep();
 const style=document.createElement('style');
 style.textContent='*{transition: none!important}';
 document.head.appendChild(style);
 const btn=()=>document.querySelector('.route-pick');
 assert(btn()&&btn().textContent.includes('跟随默认'),'first rendering');
 btn().click();
 assert(document.querySelectorAll('.route-choice').length===6,'choice count');
 assert(by("routeOptions").clientHeight>110,'picker collapsed');
 by('routeSearch').value='hk'; by('routeSearch').dispatchEvent(new Event('input'));
 assert(document.querySelectorAll('.route-choice').length===1,'search filter');
 document.querySelector('.route-choice').click();
 assert(!by('saveAppsBtn').disabled,'dirty draft');
 await loadApps(true);
 assert(btn().textContent.includes('HK,02'),'draft lost on refresh');
 by('saveAppsBtn').click(); await sleep();
 await loadApps(false);
 assert(assigned[appPath]==='HK,02'&&!assigned[extra]&&btn().textContent.includes('HK,02'),'did not persist');
 document.querySelectorAll('.route-pick')[1].click();
 [...document.querySelectorAll('.route-choice')].find(el=>el.textContent.includes(group)).click();
 await saveApps(); await loadApps(false);
 assert(assigned[extra]===group&&assigned[appPath]==='HK,02','independent selections');
 switchTab("conns"); await showRouteLog(true);
 assert(by('routeLogBody').textContent.includes('上级应用'),'history');
 switchTab("nodes"); await sleep();
 assert(document.querySelector('.nav-item.active').dataset.tab==='nodes','wrong sidebar selection');
 const hk=Array.from(by('regionPills').querySelectorAll('button')).find(b=>b.dataset.region===group);
 assert(hk && hk.textContent.includes('香港 1'),'regional filter missing');
 hk.click();
 assert(getVisibleNodes().join()==='HK,02','region disagrees with automatic group');
 setRegion('all');
 await testVisibleNodes();
 assert(delayCalls===9,'three requests per node');
 assert(getLastDelay(names[0])===90 && getLastDelay(names[1])===120 && getLastDelay(names[2])===0,'median');
 assert(by('nodeGrid').textContent.includes('成功 2/3') && by('nodeGrid').textContent.includes('波动 20 ms'),'mixed results');
 assert(by('nodeGrid').textContent.includes('超时 3 次'),'three timeouts');
 assert(by('retryProbes').textContent.includes('(2)') && !by('retryProbes').classList.contains('hidden'),'retry count');
 by('sortByDelay').checked=true;
 assert(getVisibleNodes().join('|')===names.join('|'),'sort');
 await loadProxies();
 assert(getLastDelay(names[0])===90,'polling overwrote median');
 suspend=true;
 const pending=testVisibleNodes();
 assert(by('testVisibleBtn').textContent.includes('停止'),'cancel action');
 by('testVisibleBtn').click(); await pending;
 assert(!probeJob && testingSet.size===0 && by('testVisibleBtn').textContent==='测速','cancel cleanup');
 assert(getLastDelay(names[0])===90,'cancel overwrote medians');
 suspend=false;
 const before=delayCalls;
 await testVisibleNodes(true);
 assert(delayCalls===before+6 && getLastDelay(names[1])===40 && getLastDelay(names[0])===90,'targeted retry');
 assert(by('retryProbes').classList.contains('hidden'),'stale retry control');
 suspend=true;
 const single=testSingleNode(names[0]);
 payloads['/api/selection'].revision='changed';
 await loadSelection(); await single;
 assert(!probeJob && manualTests.size===0,'discard old subscription');
 suspend=false;
 Object.assign(series,{'JP 01':[85,80,95],'HK,02':[110,0,130],'US 03':[0,0,0]});
 await testVisibleNodes();
 await sleep();
 assert([...document.querySelectorAll('.node-card')].every(el=>el.scrollWidth<=el.clientWidth+1),'node overflow');
 assert(document.body.scrollWidth<=window.innerWidth+2,'overflow');
 assert(!errors.length,errors.join(' / '));
 send("PASS WebKit app rules, history, median, timeout, cancellation, retry, subscription change and layout · " + innerWidth + ' x ' + innerHeight);
 }catch(e){send('FAIL '+String(e)+' | '+errors.join(' / '))}
});
"""#
class Observer: NSObject,WKScriptMessageHandler {
    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let str = message.body as? String else {exit(3)}
        print(str)
        if str.hasPrefix("FAIL") {exit(2)}
        guard let web = message.webView else {exit(0)}
        web.takeSnapshot(with:nil) { image, error in
            if let data = image?.tiffRepresentation, let rep = NSBitmapImageRep(data:data),
               let png = rep.representation(using:.png,properties:[:]) {
                try? png.write(to:dir.appendingPathComponent("build/panel-check.png"))
            }
            exit(0)
        }
    }
}
let cfg = WKWebViewConfiguration()
cfg.websiteDataStore = .nonPersistent()
let observer=Observer()
cfg.userContentController.add(observer,name:"test")
cfg.userContentController.addUserScript(WKUserScript(source:test,injectionTime:.atDocumentStart,forMainFrameOnly:true))
let web=WKWebView(frame:NSRect(x:0,y:0,width:1040,height:715),configuration:cfg)
web.loadHTMLString(html,baseURL:nil)
DispatchQueue.main.asyncAfter(deadline:.now()+18){print("test timeout");exit(4)}
app.run()
