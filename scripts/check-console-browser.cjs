/* Run only against the sanitized fixture. Local Chrome stays in ST's managed
 * headless profile by default. CI and explicit browser selections use Playwright. */
const fs=require('node:fs'),path=require('node:path'),cp=require('node:child_process');
const root=path.resolve(__dirname,'..');
const execFile=require('node:util').promisify(cp.execFile);
// The fixture listens on this host's loopback. st browser defaults to a remote
// browser VM that cannot reach it, so use the local headless profile unless a
// target was chosen explicitly.
async function st(args){if(args[0]==='browser'&&!process.env.ST_BROWSER_TARGET)args=['browser','--local-ai',...args.slice(1)];return (await execFile('st',args,{encoding:'utf8',maxBuffer:1024*1024})).stdout;}
const suite=fs.readFileSync(path.join(root,'hub/pkg/server/web_tests/console-browser.js'),'utf8');
const performanceSuite=fs.readFileSync(path.join(root,'hub/pkg/server/web_tests/console-performance.js'),'utf8');
const url='http://127.0.0.1:18764/?demo=true#/assets';
// Exercise the same standalone file a reviewer opens after a fresh checkout.
// A URL flag must never turn the static copy into a connected client.
async function checkOfflineDemo(browser) {
 const {pathToFileURL}=require('node:url');
 const demo=await browser.newPage({offline:true});
 const requests=[];
 const errors=[];
 demo.on('request',request=>{if(/^https?:/.test(request.url()))requests.push(request.resourceType());});
 demo.on('pageerror',error=>errors.push(error.message));
 try {
  const file=pathToFileURL(path.join(root,'build/demo/index.html'));
  file.search='?demo=false';
  await demo.goto(file.href);
  await demo.locator('#view button').filter({hasText:'Log cleanup'}).first().click();
  await demo.getByText('unknown-uploads', {exact:false}).first().waitFor({state:'visible'});
  await demo.locator('button[data-section="response"]').click();
  await demo.locator('#view .attn').first().waitFor({state:'visible'});
  if(await demo.locator('#view a[href^="/"]').count())throw Error('Offline demo links to a hub route');
  for(const section of ['response','forensics','policy']){
   if(section!=='response')await demo.locator('button[data-section="'+section+'"]').click();
   await demo.locator('body[data-section="'+section+'"] #view button').first().waitFor({state:'attached'});
   const actions=demo.locator('#view button:enabled').filter({hasText:/^(new script|collect forensics…?|sync feeds…?|release)$/i});
   if(await actions.count())throw Error('Offline '+section+' offers a live action: '+await actions.first().textContent());
  }
  if(requests.length || errors.length)throw Error('Offline demo requested a network resource or raised a page error: '+errors.join(', '));
 } finally {
  await demo.close();
 }
}
(async()=>{
 let server;
 try {
  try {await fetch(url);} catch {server=require('../hub/pkg/server/web_tests/fixture-server.cjs');await new Promise(r=>server.listening?r():server.once('listening',r));}
  let results, performanceResults;
  if(process.env.GITHUB_ACTIONS==='true' || process.env.OMINULL_TEST_BROWSER) {
   const engine=process.env.OMINULL_TEST_BROWSER || 'chromium';
   if(!['chromium','firefox','webkit'].includes(engine))throw Error('Unsupported fixture browser: '+engine);
   const playwright=require('../web-build/node_modules/playwright');
   const browser=await playwright[engine].launch({headless:true});
   console.log('Fixture browser: '+engine+' '+browser.version());
   const context=await browser.newContext();
   const page=await context.newPage();
   try {
    await page.context().tracing.start({screenshots:true,snapshots:true});
    const errors=[];page.on('pageerror',e=>errors.push(e.message));
    await page.goto(url);await page.waitForFunction(()=>window.audit?.state.assets.length>0);
    results=await page.evaluate(suite);
    if(engine==='chromium'){
     await checkOfflineDemo(browser);
     results.push({name:'Offline demo shows session attribution and response counts without a hub',pass:true});
     const memory=await require('../hub/pkg/server/web_tests/console-memory.cjs')(page);
     results.push({name:'100 table renders retain no native media queries',pass:true});
     fs.mkdirSync(path.join(root,'build'),{recursive:true});
     fs.writeFileSync(path.join(root,'build/console-memory.json'),JSON.stringify(memory,null,2));
    }
    const {default:AxeBuilder}=require('../web-build/node_modules/@axe-core/playwright');
    const accessibility=await new AxeBuilder({page}).withTags(['wcag2a','wcag2aa','wcag21aa']).analyze();
    results.push({name:'Assets WCAG A/AA automation',pass:accessibility.violations.length===0,error:accessibility.violations.map(v=>v.id).join(', ')});
    performanceResults=await page.evaluate(performanceSuite);
    fs.mkdirSync(path.join(root,'build'),{recursive:true});
    fs.writeFileSync(path.join(root,'build/console-performance.json'),JSON.stringify({engine,version:browser.version(),...performanceResults},null,2));
    if(engine==='chromium') await require('../hub/pkg/server/web_tests/console-design.cjs')(page);
    await require('../hub/pkg/server/web_tests/worker-browser.cjs')(page,context,server,url);
    results.push({name:'Application update guard, two-tab protection and anonymous offline navigation',pass:true});
    if(errors.length)results.push({name:'browser runtime',pass:false,error:errors.join('; ')});
    if(results.some(r=>!r.pass)) {fs.mkdirSync(path.join(root,'build'),{recursive:true});await page.screenshot({path:path.join(root,'build/console-failure.png'),fullPage:true});}
   } catch(error) {
    fs.mkdirSync(path.join(root,'build'),{recursive:true});
    await page.screenshot({path:path.join(root,'build/console-failure.png'),fullPage:true});
    throw error;
   } finally {
    fs.mkdirSync(path.join(root,'build'),{recursive:true});
    await context.tracing.stop({path:path.join(root,'build/console-trace.zip')});
    await browser.close();
   }
  } else {
   await st(['browser','open',url]);
   await st(['browser','eval',`(async()=>{if(location.origin!=='http://127.0.0.1:18764')throw Error('Fixture origin required');await Promise.all((await navigator.serviceWorker.getRegistrations()).map(r=>r.unregister()));await Promise.all((await caches.keys()).filter(k=>k.startsWith('ominull-shell-v')).map(k=>caches.delete(k)));})()`]);
   await st(['browser','reload']);
   const output=await st(['browser','eval',suite]);
   const detail=output.match(/details:([^|\s]+)/);
   results=JSON.parse(detail?fs.readFileSync(path.resolve(root,detail[1]),'utf8'):output);
   const perfOutput=await st(['browser','eval',performanceSuite]);
   const perfDetail=perfOutput.match(/details:([^|\s]+)/);
   performanceResults=JSON.parse(perfDetail?fs.readFileSync(path.resolve(root,perfDetail[1]),'utf8'):perfOutput);
  }
  const large=performanceResults.results.find(r=>r.assets===1007);
  // A conservative shared-runner budget; the recorded reference target is
  // 100ms. Timing is secondary to the deterministic mounted-row bound.
  results.push({name:'1007 assets: <=100 mounted rows',pass:!!large && large.mountedRows<=100});
  if(!process.env.OMINULL_TEST_BROWSER || process.env.OMINULL_TEST_BROWSER==='chromium')
   results.push({name:'Chromium: <250ms render budget',pass:!!large && Math.max(...large.renders)<250});
  for(const result of results) console.log(`${result.pass?'PASS':'FAIL'} ${result.name}${result.error?': '+result.error:''}`);
  if(results.some(result=>!result.pass))process.exitCode=1;
 } finally {if(server)server.close();}
})().catch(error=>{console.error(error.message);process.exitCode=1;});
