package server

import "encoding/json"

const diagnosticsRendererJS = `  function renderChecks(box,body,compact){
    box.textContent="";
    function node(tag,cls,text){var out=document.createElement(tag);if(cls)out.className=cls;if(text!==undefined)out.textContent=text;return out;}
    if(!body.results?.length){box.textContent="No check results returned. Run the checks again.";return;}
    var results=body.results,counts={pass:0,fail:0,warn:0,not_configured:0};
    results.forEach(function(item){counts[item.state]=(counts[item.state]||0)+1;});
    var summary=node("div","diag-summary");
    [["pass","Pass"],["fail","Fail"],["warn","Warning"],["not_configured","Not configured"]].forEach(function(pair){summary.appendChild(node("span","st",String(counts[pair[0]])+" "+pair[1]));});
    var grid=node("div","diag-grid"),other=node("div","diag-grid");
    var details=node("details","setup-group");
    details.appendChild(node("summary","","Other checks"));
    results.forEach(function(item){
      var card=node("article","diag");card.dataset.state=item.state||"not_configured";
      card.appendChild(node("span","diag-mark",item.state==="pass"?"\u2713":item.state==="fail"?"\u00d7":item.state==="warn"?"!":"\u2013"));
      var copy=node("div");copy.appendChild(node("h3","",item.title||"Check"));copy.appendChild(node("p","",item.summary||"No result"));
      if(item.evidence)copy.appendChild(node("p","evidence",item.evidence));
      if(item.remediation)copy.appendChild(node("p","remediation",item.remediation));
      card.appendChild(copy);
      var important=item.state==="fail"||item.id==="heartbeats"||item.id==="telemetry"||item.id==="response_trust";
      (compact&&!important?other:grid).appendChild(card);
    });
    box.append(summary,grid);
    if(other.childElementCount){details.appendChild(other);box.appendChild(details);}
  }`

func setupWizardDocument(csrf, version string, complete bool) ([]byte, string) {
	nonce := newCSPNonce()
	state, _ := json.Marshal(map[string]interface{}{"csrf": csrf, "complete": complete})
	document := `<!doctype html>
<html lang="en">
<head>` + consoleSharedHead("Ominull setup wizard", nonce, version) + `<link rel="stylesheet" href="/pages.css"></head>
<body class="setup-page">
<main class="setup-shell">
  <header class="setup-head"><div><h1>Ominull setup wizard</h1><p class="sub">Connect your first machine and check its traffic.</p></div><a class="btn" href="/status">Status</a></header>
  <nav class="setup-progress" aria-label="Setup progress">
    <button type="button" data-nav="0" aria-current="step"><b>01</b>Preflight</button>
    <button type="button" data-nav="1"><b>02</b>Network</button>
    <button type="button" data-nav="2"><b>03</b>Security</button>
    <button type="button" data-nav="3"><b>04</b>Install agent</button>
    <button type="button" data-nav="4"><b>05</b>Verify</button>
  </nav>
  <form id="setup-form" novalidate>
    <section class="setup-step" data-step="0">
      <h2>Host preflight</h2><p>Set the hub addresses first. You can install the agent once the hub has the signed downloads.</p>
      <div class="setup-actions"><button class="btn" id="rerun-preflight" type="button">Run again</button><button class="btn btn-primary" data-next="1" type="button">Configure network</button></div>
      <div id="checks-preflight" role="status">Running checks…</div>
    </section>
    <section class="setup-step" data-step="1" hidden>
      <h2>Administrator and network</h2><p>Enter the addresses people and machines can reach. Leave off paths such as /setup and /install.</p>
      <div class="setup-fields">
        <label>Administrator email<input name="email" type="email" autocomplete="email" required placeholder="operator@example.invalid"></label>
        <label>Network mode<select name="network_mode"><option value="lan">LAN or private network</option><option value="cloudflare">Cloudflare Tunnel and Access</option></select></label>
        <label class="field-wide">Console URL<input name="console_url" type="url" required placeholder="https://hub.lan:8443"><span class="why">Use a DNS name for passkeys. Changing it later invalidates existing passkeys.</span></label>
        <label class="field-wide">HTTPS agent URL<input name="agent_url" type="url" required placeholder="https://hub.lan:9443"><span class="why">Agents use this address for downloads, enrollment and reporting. Keep browser sign-in off this route.</span></label>
      </div>
      <p id="hosted-hint" hidden>Use different HTTPS hostnames. Set up the tunnel and Access policy in Cloudflare before you continue.</p>
      <div class="setup-actions"><button class="btn" data-back="0" type="button">Back</button><button class="btn btn-primary" data-next="2" type="button">Security settings</button></div>
    </section>
    <section class="setup-step" data-step="2" hidden>
      <h2>Certificates and sign-in</h2>
      <p id="hub-ca-info">For a LAN console with a hub-issued certificate, trust the hub CA on your computer first. On the hub, run <code>sudo ominullctl console export-ca --out ca.crt</code> and import the file into your trust store. <a href="/api/v1/pki/ca.crt" download="ca.crt">Download CA from this hub</a></p>
      <div class="setup-fields">
        <label>Agent server certificate<select name="tls_mode"><option value="self-issued">Issued by the hub</option><option value="custom">Use certificate files</option></select></label>
        <label>Agent client certificates<select name="client_certs"><option value="optional">Verify when presented</option><option value="required">Require on every agent</option><option value="off">Off for recovery</option></select></label>
        <fieldset class="setup-group setup-fields" id="certificate-files" hidden>
          <legend>Certificate files on the hub</legend>
          <label>Certificate path<input name="tls_cert_file" type="text" required placeholder="/etc/ominull/server.crt"></label>
          <label>Key path<input name="tls_key_file" type="text" required placeholder="/etc/ominull/server.key"></label>
        </fieldset>
        <label class="field-wide" id="extra-names">Additional certificate names (optional)<input name="tls_hosts" type="text" placeholder="Separate names with commas"></label>
        <details class="setup-group" id="cloudflare-fields">
          <summary>Cloudflare Access</summary>
          <div class="setup-fields">
            <label>Access team<input name="access_team" type="text" placeholder="team-name"></label>
            <label>Application audience<input name="access_audience" type="text"></label>
          </div>
        </details>
        <details class="setup-group" id="oidc-fields">
          <summary>OpenID Connect (optional)</summary>
          <div class="setup-fields">
            <label class="field-wide">HTTPS issuer<input name="oidc_issuer" type="url" placeholder="https://issuer.example.invalid"></label>
            <label>Client ID<input name="oidc_client_id" type="text"></label>
            <label>Redirect URL<input name="oidc_redirect_url" type="url" placeholder="https://console.example.invalid/oidc/callback"></label>
            <label class="field-wide">Client secret<input name="oidc_client_secret" type="password" autocomplete="new-password" placeholder="Leave blank to keep the saved secret"></label>
          </div>
        </details>
      </div>
      <p id="save-message" class="setup-message" role="status"></p>
      <div class="setup-actions"><button class="btn" data-back="1" type="button">Back</button><button id="save" class="btn btn-primary" type="submit" disabled>Save and continue</button></div>
    </section>
    <section class="setup-step" data-step="3" hidden>
      <h2>Install the first agent</h2><p>Run the downloaded script on the machine you want to monitor. It checks the signed package, installs the agent and enrolls this machine once.</p>
      <p id="install-state" class="setup-message" role="status"></p>
      <div class="setup-fields">
        <label>Operating system<select id="setup-platform"><option value="linux">Linux (.deb)</option><option value="windows">Windows (.msi)</option></select></label>
        <label>Role<select id="setup-role"><option value="workstation">Workstation</option><option value="server">Server</option><option value="kiosk">Kiosk</option><option value="appliance">Appliance</option></select></label>
      </div>
      <div class="setup-actions"><button class="btn" data-back="2" type="button">Back</button><div><button id="setup-generate" class="btn btn-primary" type="button" disabled>Create installer</button><button class="btn" data-next="4" type="button">Verify agent</button></div></div>
      <div id="setup-installer" class="setup-message" aria-live="polite"></div>
      <details id="setup-push" hidden>
        <summary>Push to one computer over SSH</summary>
        <p>Use an authorized hub CLI with a known SSH host. Replace the login and HOST. Linux needs passwordless sudo or root without --sudo. Windows needs an administrator.</p>
        <pre id="push-command" class="cmd"></pre>
        <p>Push creates its own one-use invitation. After the install, check the heartbeat and traffic in Verify.</p>
      </details>
    </section>
    <section class="setup-step" data-step="4" hidden>
      <h2>Verify and finish</h2><p>Check for a current native agent heartbeat and recent traffic from the same machine. The local transport test uses a temporary identity. Open Traffic in the console to inspect the connection.</p>
      <div class="setup-actions"><button class="btn" data-back="3" type="button">Back</button><div><button id="rerun-final" class="btn" type="button">Run checks again</button><button id="complete" class="btn btn-primary" type="button" disabled>Complete setup</button></div></div>
      <p id="complete-message" class="setup-message" role="status"></p>
      <div id="checks-final" role="status">Running checks…</div>
    </section>
  </form>
</main>
<script nonce="` + nonce + `">
(function(){
  "use strict";
  var SETUP=` + string(state) + `,current=0,saved=null,dirty=false,checking=false;
  const q=s=>document.querySelector(s),form=q("#setup-form"),field=n=>form.elements.namedItem(n);
  const generate=q("#setup-generate"),complete=q("#complete"),installer=q("#setup-installer");
  function node(tag,cls,text){const el=document.createElement(tag);el.className=cls;el.textContent=text;return el;}
  function message(target,text,tone){target.textContent=text;target.dataset.tone=tone||"";}
  function show(step){
    current=step;
    for(const section of document.querySelectorAll("[data-step]"))section.hidden=Number(section.dataset.step)!==step;
    for(const button of document.querySelectorAll("[data-nav]")){
      if(Number(button.dataset.nav)===step)button.setAttribute("aria-current","step");
      else button.removeAttribute("aria-current");
    }
    const title=q("[data-step]:not([hidden]) h2");
    title.tabIndex=-1;
    title.focus({preventScroll:true});
    window.scrollTo(0,0);
  }
  function valid(step){
    const bad=q('[data-step="'+step+'"] :is(input,select):invalid');
    if(!bad)return true;
    if(current!==step)show(step);
    const group=bad.closest("details");
    if(group)group.open=true;
    bad.reportValidity();
    return false;
  }
  for(const button of document.querySelectorAll("[data-nav],[data-next],[data-back]")){
    button.onclick=()=>{
      const d=button.dataset;
      if(d.next&&!valid(current))return;
      const step=Number(d.nav||d.next||d.back);
      show(step);
      if(step===4||step===3||step===0)load();
    };
  }
  async function api(url,data){
    const options={headers:{"Content-Type":"application/json","X-CSRF-Token":SETUP.csrf}};
    if(data){options.method="POST";options.body=JSON.stringify(data);}
    const response=await fetch(url,options);
    if(response.status===401||response.status===403)throw new Error("Reopen /setup with a fresh local token to continue.");
    const body=await response.json().catch(()=>null);
    if(!body||!response.ok)throw new Error(body?.error||"The hub could not answer. Check the service and try again.");
    return body;
  }
` + diagnosticsRendererJS + `
  function syncConditional(){
    const hosted=field("network_mode").value==="cloudflare",custom=field("tls_mode").value==="custom";
    q("#hosted-hint").hidden=!hosted;
    q("#hub-ca-info").hidden=hosted;
    q("#extra-names").hidden=custom;
    q("#certificate-files").hidden=q("#certificate-files").disabled=!custom;
    field("access_team").required=field("access_audience").required=hosted;
    if(hosted)q("#cloudflare-fields").open=true;
  }
  function hydrate(c){
    for(const [key,value] of Object.entries(c)){
      const input=field(key);
      if(input&&value)input.value=Array.isArray(value)?value.join(", "):value;
    }
    q("#oidc-fields").open=!!c.oidc_issuer;
    q("#cloudflare-fields").open=!!c.access_team;
    syncConditional();
  }
  const push=q("#setup-push"),platform=q("#setup-platform"),role=q("#setup-role");
  function showPush(){
    q("#push-command").textContent="ominullctl enrol push --platform "+platform.value+" --role "+role.value+
      (platform.value==="linux"?" --sudo user@HOST":" admin@HOST");
  }
  platform.onchange=role.onchange=showPush;
  form.oninput=event=>{
    installer.replaceChildren();
    if(!event.target.name)return;
    push.hidden=true;
    dirty=true;
    generate.disabled=complete.disabled=true;
    message(q("#save-message"),"");
    syncConditional();
  };
  async function load(){
    if(checking)return;
    checking=true;
    push.hidden=true;
    generate.disabled=complete.disabled=true;
    const boxes=[q("#checks-preflight"),q("#checks-final"),q("#install-state")];
    for(const box of boxes)message(box,"Running checks…");
    try{
      const body=await api("/api/v1/setup/status");
      if(!body.results?.length||!body.configuration)throw new Error("Setup checks are unavailable. Run the checks again.");
      const results=body.results;
      const network=results.find(r=>r.id==="network"),packages=results.find(r=>r.id==="package");
      const configured=network?.state==="pass"&&body.configuration.agent_url&&body.configuration.console_url;
      if(!saved&&!dirty){
        hydrate(body.configuration);
        if(current===0&&configured&&!SETUP.complete)show(3);
      }
      saved=body.configuration;
      q("#save").disabled=false;
      renderChecks(boxes[0],{results:results.filter(r=>!["heartbeats","telemetry"].includes(r.id))},true);
      renderChecks(boxes[1],body,true);
      const blocker=[network,packages,...results.filter(r=>["tls","bootstrap","cloudflare","dns","pki"].includes(r.id))].find(r=>r?.state==="fail");
      if(dirty)message(boxes[2],"Save your changes in Security before you continue.","warn");
      else if(blocker)message(boxes[2],[blocker.summary,blocker.evidence,blocker.remediation].filter(Boolean).join(" "),"crit");
      else if(!configured||packages?.state!=="pass")message(boxes[2],"Check Network and the signed downloads in Preflight.","warn");
      else{
        message(boxes[2],"Agent URL · "+body.configuration.agent_url);
        generate.disabled=false;
        showPush();push.hidden=false;
      }
      if(generate.disabled)installer.replaceChildren();
      complete.disabled=dirty||!configured||body.has_failures!==false;
      if(dirty)message(q("#complete-message"),"Save your changes in Security first.","warn");
    }catch(error){
      for(const box of boxes)message(box,error.message,"crit");
    }finally{checking=false;}
  }
  form.onsubmit=async event=>{
    event.preventDefault();
    if(!valid(1))return;
    if(current===1){show(2);return;}
    if(current!==2||!saved||!valid(2))return;
    const save=q("#save-message"),data=Object.fromEntries(new FormData(form));
    const {email,oidc_client_secret,...config}=data;
    config.cloudflare=config.network_mode==="cloudflare";
    config.tls_hosts=config.tls_hosts.split(",").map(v=>v.trim()).filter(Boolean);
    for(const key of ["console_tls_listen","console_tls_cert_file","console_tls_key_file"])config[key]=saved[key];
    q("#save").disabled=true;
    message(save,"Saving settings…");
    try{
      const result=await api("/api/v1/setup/apply",{configuration:config,local_admin_email:email,oidc_client_secret});
      field("oidc_client_secret").value="";
      dirty=false;
      message(q("#complete-message"),"");
      if(result.restart_required){
        generate.disabled=complete.disabled=true;
        message(save,"Saved. On the hub, restart ominull-hub.service, run sudo ominullctl setup-token --rotate and open "+config.console_url.replace(/\/+$/,"")+"/setup with the new token.","warn");
      }else{
        message(save,"Settings saved.","ok");
        show(3);
        await load();
      }
    }catch(error){message(save,error.message,"crit");}
    finally{
      q("#save").disabled=false;
      if(current===2)save.scrollIntoView({block:"nearest"});
    }
  };
  generate.onclick=async()=>{
    generate.disabled=platform.disabled=role.disabled=true;
    message(installer,"Creating installer…");
    try{
      const result=await api("/api/v1/enrolment/script",{platform:platform.value,kind:"invitation",role:role.value,one_liner:true});
      if(dirty)return;
      if(!result.script||!result.filename)throw new Error("No installer returned. Check the signed downloads in Preflight.");
      const button=node("button","btn btn-primary","Download "+result.filename);
      button.type="button";
      button.onclick=()=>{
        const link=document.createElement("a");
        link.href=URL.createObjectURL(new Blob([result.script],{type:"text/plain"}));
        link.download=result.filename;
        link.click();
        setTimeout(()=>URL.revokeObjectURL(link.href),1000);
      };
      const how=platform.value==="windows"?"Run in PowerShell as Administrator.":"Run with sudo bash "+result.filename+".";
      installer.replaceChildren(button,node("p","",how+" Keep this file private. It contains a one-use code"+(result.expires_in?" valid for "+result.expires_in:"")+"."));
      if(result.one_liner_warning)installer.append(node("p","pending",result.one_liner_warning));
      if(result.one_liner&&result.enrollment_code){
        const alt=document.createElement("details");
        alt.append(node("summary","","Use a command and separate code"),node("p","","Run on a machine that trusts the agent URL. Enter the code when prompted."),node("pre","cmd",result.one_liner),node("pre","cmd",result.enrollment_code));
        installer.append(alt);
      }
    }catch(error){message(installer,error.message,"crit");}
    finally{
      platform.disabled=role.disabled=false;
      generate.disabled=dirty||checking;
      if(current===3)installer.scrollIntoView({block:"nearest"});
    }
  };
  q("#rerun-preflight").onclick=q("#rerun-final").onclick=load;
  complete.onclick=async()=>{
    const target=q("#complete-message");
    complete.disabled=true;
    message(target,"Checking the agent and its traffic…");
    try{
      await api("/api/v1/setup/complete",{});
      message(target,"Setup complete. Opening the console…","ok");
      location.assign("/");
    }catch(error){message(target,error.message,"crit");await load();}
  };
  syncConditional();show(SETUP.complete?4:0);load();
})();
</script>
</body></html>`
	return []byte(document), nonce
}
