const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(require('node:path').join(__dirname, '../web/app.js'), 'utf8');

function fixture() {
  const ep = {id:'a', tenant_id:'one', status:'online', is_isolated:true};
  const asset = {key:'asset', name:'shared', tenantId:'one', endpoint:ep};
  const report = {endpoint_id:'a', verification:'agent', hub_isolated:true, agent_isolated:true, reported_at:new Date().toISOString()};
  const state = {assetByKey:{asset}, fleetTrust:{a:report}, baselineByEndpoint:{}};
  const context = vm.createContext({state, resources:{}, lockRow:id=>state.fleetTrust[id], parseTime:v=>v ? new Date(v) : null});
  vm.runInContext(source.slice(source.indexOf('  var STATE_ONLINE'), source.indexOf('  function bestClaim(')), context);
  return {ep, asset, report, state, context};
}

test('a finding never targets a namesake, retired endpoint or another tenant', () => {
  const {context, ep, asset} = fixture();
  const alert = {hostname:'shared', endpoint_id:'a', tenant_id:'one'};
  assert.equal(context.assetForAlert(alert), asset);
  for (const change of [{endpoint_id:'gone'}, {endpoint_id:''}, {tenant_id:'two'}]) {
    assert.equal(context.assetForAlert({...alert, ...change}), null);
  }
  ep.status = 'retired';
  assert.equal(context.assetForAlert(alert), null);
});

test('only a recent agent report can support an isolation claim', () => {
  const {context, ep, state, report} = fixture();
  const word = () => context.isolationState(ep).word;
  assert.equal(word(), 'Isolated');
  ep.status = 'offline';
  assert.match(word(), /offline/i);
  ep.status = 'online';
  state.fleetTrustError = 'unreachable';
  assert.match(word(), /unknown/i);
  state.fleetTrustError = '';
  report.hub_isolated = false;
  assert.match(word(), /conflict/i);
  report.hub_isolated = true;
  report.agent_isolated = false;
  assert.match(word(), /mismatch/i);
  report.agent_isolated = true;
  report.reported_at = new Date(Date.now()-60000).toISOString();
  assert.match(word(), /stale/i);
  delete report.reported_at;
  assert.match(word(), /unknown/i);
  state.fleetTrust = {a:{verification:'unknown', hub_isolated:true}};
  assert.match(word(), /unconfirmed/i);
});

test('clock differences name the direction without changing isolation evidence', () => {
  const {context, ep, report} = fixture();
  for (const [seconds, direction] of [[10800, /ahead of the hub/], [-10800, /behind the hub/]]) {
    report.clock_skew_seconds = seconds;
    assert.match(context.clockWarning(report), direction);
    assert.equal(context.isolationState(ep).word, 'Isolated');
  }
});

test('an accepted release waits for a newer report, and can still disagree', () => {
  const {context, ep, report} = fixture();
  report.reported_at = new Date(Date.now()-5000).toISOString();
  context.awaitIsolationReport(ep, false);
  report.hub_isolated = ep.is_isolated = false;
  assert.equal(context.isolationState(ep).word, 'Release pending');
  report.reported_at = new Date().toISOString();
  assert.match(context.isolationState(ep).word, /mismatch/i);
  report.agent_isolated = false;
  assert.equal(context.isolationState(ep).word, 'Not isolated');
});

function actions() {
  const {context, asset} = fixture();
  const calls = [], sheets = [], notices = [];
  Object.assign(context, {
    arrayOf:v=>Array.isArray(v)?v:[], READ_ONLY:false, sheetEl:null,
    h:(tag, props, ...children)=>({tag, ...props, children}),
    openSheet:(title, body, buttons)=>sheets.push({title, body, buttons}),
    closeSheet:()=>{}, refresh:()=>{}, toast:text=>notices.push(text),
    request:(path, method, body)=>{
      calls.push({path, method, body});
      return context.reply();
    }
  });
  for (const [start, end] of [['isolationTarget','openIsolateSheet'], ['sendBulkIsolate','pushAgentUpdates']]) {
    vm.runInContext(source.slice(source.indexOf('  function '+start+'('), source.indexOf('  function '+end+'(')), context);
  }
  return {context, asset, calls, sheets, notices};
}
const settle = () => new Promise(resolve=>setImmediate(resolve));

test('only an explicit readiness refusal for a selected endpoint offers an override', async () => {
  for (const [on, body] of [[true,{monitor_only:['a']}], [false,{override:'force',endpoint_id:'a'}],
    [true,{override:'force',endpoint_id:'other'}], [true,{override:'force',endpoint_id:'a'}]]) {
    const {context, asset, calls, sheets} = actions();
    context.reply = ()=>Promise.reject({status:409, message:'refused', body});
    context.sendBulkIsolate([asset], on);
    await settle();
    const override = sheets[0].buttons.find(b=>b.text==='Isolate anyway');
    assert.equal(!!override, on && body.endpoint_id==='a');
    assert.equal(calls.length,1);
    if (override) {
      context.reply = ()=>Promise.resolve({affected_endpoints:1});
      override.on.click();
      await settle();
      assert.deepEqual(JSON.parse(JSON.stringify(calls[1].body)), {scope:'ids', ids:['a'], allow_ips:[], force:true});
    }
  }
});

test('partial results name skipped or recorded hosts without claiming success for all', async () => {
  const {context, asset, sheets, notices} = actions();
  context.reply = ()=>Promise.resolve({affected_endpoints:0, excluded_monitor_only:['a']});
  context.sendBulkIsolate([asset], true);
  await settle();
  assert.match(JSON.stringify(sheets[0]), /Skipped monitor-only hosts · a/);
  context.reply = ()=>Promise.reject({status:500, message:'interrupted', body:{isolated:['a']}});
  context.sendBulkIsolate([asset], true);
  await settle();
  assert.match(JSON.stringify(sheets[1]), /Hub recorded isolation for a/);
  context.reply = ()=>Promise.reject({status:500, message:'interrupted', body:{released:['a']}});
  context.sendBulkIsolate([asset], false);
  await settle();
  assert.match(JSON.stringify(sheets[2]), /Hub recorded release for a/);
  assert.deepEqual(notices, []);
});

test('a mismatched baseline or a rebound asset cannot authorize a write', async () => {
  const {context, asset, calls} = actions();
  context.reply = ()=>Promise.resolve({resolution:{endpoint_id:'other'},ready:true});
  await assert.rejects(context.readBaseline('a'), /No matching/);
  context.state.assetByKey.asset = {...asset, endpoint:{...asset.endpoint, tenant_id:'two'}};
  context.sendIsolation(asset, true, true);
  context.sendBulkIsolate([asset], false);
  assert.equal(calls.filter(c=>c.method==='POST').length,0);
});

test('a release reply for a different host leaves the result uncertain', async () => {
  const {context, asset, calls, notices, sheets} = actions();
  context.reply = ()=>Promise.resolve({endpoint_id:'other', status:'unisolated'});
  context.sendIsolation(asset, false);
  await settle();
  assert.deepEqual(JSON.parse(JSON.stringify(calls)), [
    {path:'/api/v1/endpoints/unisolate', method:'POST', body:{endpoint_id:'a'}}
  ]);
  assert.match(sheets[0].title, /uncertain/);
  assert.deepEqual(notices, []);
});
