"use strict";
const byId = id => document.getElementById(id);
const statuses = {pass:["PASS","good"],warning:["WARNING","warn"],danger:["DANGER","bad"],unverified:["未検証","unknown"]};
let token = "", report = null, busy = false, registrationEnabled = false, historyEnabled = false;
let aiModel = null, aiChecks = new Set();
const notice = (message, error=false) => { byId("notice").textContent = message; byId("notice").classList.toggle("error",error); };
function controls(){
  const hasTarget = !!byId("target").value;
  byId("scan").disabled = busy || !hasTarget;
  byId("sast").disabled = busy || !hasTarget || !registrationEnabled;
  byId("online").disabled = busy || !hasTarget || !registrationEnabled;
  byId("include-details").disabled = busy || !hasTarget || !registrationEnabled;
  byId("include-kev").disabled = busy || !hasTarget || !registrationEnabled || !byId("include-details").checked;
  byId("sbom").disabled = busy || !hasTarget;
  byId("target").disabled = busy;
  byId("ai-close").disabled = busy;
  for(const button of document.querySelectorAll(".ai-explain")) button.disabled = busy;
  byId("logout").disabled = busy;
  byId("history-refresh").disabled = busy || !hasTarget || !historyEnabled;
  byId("print-report").disabled = busy || !report;
  for(const element of byId("register-form").elements) element.disabled = busy || !registrationEnabled;
}
async function request(path, method="GET", body){
  const headers = {Authorization:"Bearer "+token};
  if(body !== undefined) headers["Content-Type"]="application/json";
  const response = await fetch(path,{method,headers,body:body===undefined?undefined:JSON.stringify(body),cache:"no-store",credentials:"omit",redirect:"error"});
  if(!response.ok){
    const message = {400:"入力値・許可範囲を確認してください。",401:"トークンが正しくありません。",403:"許可されていない操作です。",404:"対象は許可リストに存在しません。",409:"対象名が重複しているか、設定が変更されました。",422:"入力形式と許可確認を確認してください。",429:"他の操作が実行中です。",503:"ローカル認証が未設定です。",502:"Ollamaに接続できないか、モデルの応答が不正です。ローカルモデルの起動と取得を確認してください。"}[response.status] || "処理に失敗しました。";
    throw new Error(message);
  }
  return response.json();
}
function element(tag,text,style){
  const node = document.createElement(tag);
  node.textContent=text;
  if(style) node.className=style;
  return node;
}
async function refresh(selected){
  const data=await request("/v1/targets"), config=await request("/v1/dashboard/config");
  const select=byId("target");
  select.replaceChildren();
  for(const name of data.targets) {
    const option=element("option",name); option.value=name; select.append(option);
  }
  if(!data.targets.length){const option=element("option","登録対象なし");option.value="";select.append(option);}
  if(selected && data.targets.includes(selected)) select.value=selected;
  registrationEnabled=config.registration_enabled===true;
  historyEnabled=config.history_enabled===true;
  aiModel=typeof config.ai_model==="string"?config.ai_model:null;
  aiChecks=new Set(Array.isArray(config.ai_checks)?config.ai_checks:[]);
  byId("ai-note").textContent=aiModel?"AI解説（"+aiModel+"）: 対応する警告に表示されます。ルールの一般情報のみをローカルOllamaに渡します。":"AI解説は起動時にローカルモデルを有効化すると利用できます。";
  await refreshHistory();
  byId("registration-note").textContent=registrationEnabled?"許可ディレクトリ内の相対パス。URL、ソース、依存JSONのどれか1つ以上を登録。":"読み取り専用モードです。登録するには dashboard コマンドで起動してください。";
  controls();
}
function clearAI(){
  byId("ai-panel").hidden=true;
  byId("ai-meta").textContent="";
  byId("ai-answer").textContent="";
  byId("ai-reference").textContent="";
  byId("ai-truncated").hidden=true;
}
function clearReport(){
  clearAI();
  report=null;
  for(const status of Object.keys(statuses)) byId(status).textContent="—";
  byId("result-title").textContent="対象を選択して診断を開始";
  byId("sast-meta").hidden=true;
  byId("sast-meta").textContent="";
  byId("download").disabled=true;
  byId("print-report").disabled=true;
  byId("findings").replaceChildren(element("p","診断結果がここに表示されます。","empty"));
  byId("limitations").replaceChildren();
  byId("component-panel").hidden=true;
  byId("components").replaceChildren();
  byId("component-summary").textContent="";
  byId("advisory-panel").hidden=true;
  byId("advisory-details").replaceChildren();
  byId("advisory-summary").textContent="";
  byId("risk-panel").hidden=true;
  byId("risk-summary").textContent="";
  byId("risk-groups").replaceChildren();
}
function renderComponents(){
  const rows=report.components, info=report.component_inventory;
  byId("component-panel").hidden=!Array.isArray(rows)||!info;
  const body=byId("components");
  body.replaceChildren();
  if(byId("component-panel").hidden)return;
  byId("component-summary").textContent="検出 "+info.detected+" 件 · 仮想環境由来 "+info.installed_identities+" 件 · OSV照会完了 "+info.fully_queried+" 件 · 表示 "+info.listed+" 件";
  for(const component of rows){
    const [label,style]=statuses[component.status]||statuses.unverified;
    const tr=element("tr","");
    const name=element("td",String(component.name));
    name.append(element("small",String(component.ecosystem)));
    const state=element("td","");
    state.append(element("span",label,"status "+style));
    if(component.advisory_count!==null && component.advisory_count!==undefined)
      state.append(element("small","一致 "+String(component.advisory_count)+" 件"+(component.fully_queried?"":"（一部のみ）")));
    tr.append(name,element("td",String(component.version)),element("td",(component.origins||[]).join(", ")),state);
    body.append(tr);
  }
  if(!rows.length){
    const tr=element("tr",""), cell=element("td","対応するライブラリが見つかりませんでした。","empty");
    cell.colSpan=4;tr.append(cell);body.append(tr);
  }
}
function renderAdvisories(){
  const detail=report.advisory_details, info=report.advisory_detail_summary;
  byId("advisory-panel").hidden=!Array.isArray(detail)||!info;
  const list=byId("advisory-details");list.replaceChildren();
  if(byId("advisory-panel").hidden)return;
  byId("advisory-summary").textContent="一致ID "+info.matched_ids+" 件 · 詳細取得 "+info.retrieved+" 件 · 詳細未確認 "+info.unverified+" 件";
  for(const item of detail){
    const row=element("article","","finding");
    row.append(element("strong",String(item.id)));
    if(item.status!=="retrieved"){
      row.append(element("p","詳細を取得できませんでした。元の一致判定は維持されます。","recommendation"));
    }else{
      row.append(element("p",item.summary||"概要の提供なし"));
      row.append(element("p","CVE: "+((item.cves||[]).join(", ")||"提供なし")+" / CWE: "+((item.cwes||[]).join(", ")||"提供なし")));
      row.append(element("p","提供元の深刻度: "+((item.severity_labels||[]).join(", ")||"提供なし")));
      row.append(element("p","CVSSベクトル: "+((item.cvss_vectors||[]).map(v=>v.type+" "+v.vector).join(", ")||"提供なし"),"recommendation"));
      row.append(element("p",item.description||"詳細説明の提供なし"));
      for(const p of item.packages||[]){
        row.append(element("p",p.name+" "+p.version+" — 修正の記録: "+((p.fixed_events||[]).join(", ")||"提供なし"),"recommendation"));
      }
      row.append(element("p","出典: "+String(item.source),"recommendation"));
    }
    list.append(row);
  }
  if(!detail.length) list.append(element("p",info.matched_ids?"詳細未確認。":"一致IDがないため、詳細照会は行いませんでした。","empty"));
}
function renderRisk(){
  const rows=report.risk_groups, info=report.risk_summary;
  const panel=byId("risk-panel"), list=byId("risk-groups");
  panel.hidden=!Array.isArray(rows)||!info;list.replaceChildren();
  if(panel.hidden)return;
  const kev=info.kev||{};
  const kevLabels={retrieved:"取得済み",not_requested:"未選択",not_needed:"一致なし・照会不要",unverified:"未検証"};
  byId("risk-summary").textContent="元の一致 "+info.matched_package_advisory_pairs+" 件 · 別名統合後 "+info.total_groups+" グループ · 表示 "+info.displayed_groups+" 件 · KEV "+(kevLabels[kev.status]||"未検証")+(kev.date?" ("+kev.date+")":"");
  for(const item of rows){
    const tr=element("tr","");
    const first=element("td",item.priority+(item.provisional?"（暫定）":""));
    first.append(element("small",item.name+" "+item.version));
    const ids=element("td",(item.cves||[]).join(", ")||"CVE未確認");
    ids.append(element("small",(item.advisory_ids||[]).join(", ")));
    const k={listed:"掲載あり",not_listed:"既知CVEの一致なし",not_requested:"未選択",unverified:"未検証"};
    const scoring=element("td",item.cvss_base_max===null?"未評価":String(item.cvss_base_max));
    for(const score of item.cvss_scores||[]) scoring.append(element("small",score.type+" "+(score.base_score===null?"未評価":String(score.base_score))));
    tr.append(first,scoring,ids,element("td",k[item.kev_status]||"未検証"));
    list.append(tr);
  }
  if(!rows.length){const tr=element("tr",""), cell=element("td","照会できた一致IDはありません。","empty");cell.colSpan=4;tr.append(cell);list.append(tr);}
}
function renderReport(){
  if(!report)return;
  for(const status of Object.keys(statuses)) byId(status).textContent=String(report.summary[status]??0);
  byId("result-title").textContent=(report.mode==="dependency-online"?"オンライン依存検査 · ":report.mode==="sast"?"ソースコード静的解析 · ":"")+String(report.target??byId("target").value)+" · "+String(report.observed_at??"");
  const sastMeta=byId("sast-meta"), stat=report.sast_summary;
  sastMeta.hidden=!stat;
  sastMeta.textContent=stat?"検査ファイル "+stat.checked+" 件（Python "+stat.python+" / JS "+stat.javascript+" / HTML "+stat.html+"） · 候補 "+stat.candidates+" 件 · "+(stat.partial?"一部未検証":"選択ルールの範囲内")+"。脆弱性確定ではありません。":"";
  byId("download").disabled=false;
  byId("print-report").disabled=false;
  const filter=byId("filter").value;
  const list=byId("findings");
  list.replaceChildren();
  const findings=(report.findings||[]).filter(f=>filter==="all"||f.status===filter);
  const priority={danger:0,warning:1,unverified:2,pass:3};
  findings.sort((a,b)=>(priority[a.status]??4)-(priority[b.status]??4));
  for(const f of findings){
    const row=element("article","","finding"), top=element("div","","finding-top");
    const [label,style]=statuses[f.status]||["UNKNOWN","unknown"];
    top.append(element("span",label,"status "+style),element("strong",String(f.check)));
    row.append(top,element("p",String(f.evidence??"")),element("p",String(f.recommendation??""),"recommendation"));
    if(aiModel && aiChecks.has(f.check) && ["warning","danger"].includes(f.status)){
      const button=element("button","AI解説・修正提案","secondary ai-explain");
      button.type="button";button.disabled=busy;
      button.addEventListener("click",()=>explainFinding(f.check));
      row.append(button);
    }
    list.append(row);
  }
  if(!findings.length) list.append(element("p","該当する所見はありません。","empty"));
  byId("limitations").replaceChildren(...(report.limitations||[]).map(x=>element("li",String(x))));
  renderComponents();
  renderAdvisories();
  renderRisk();
}
function explainFinding(check){
  if(busy||!report||!aiModel||!aiChecks.has(check))return;
  if(!window.confirm("ローカルOllama（"+aiModel+"）へルールの一般情報のみを渡します。ソース、ファイル名、URL、パッケージ名、認証情報は渡しません。Ollamaのクラウド機能を無効にしたことを確認し、AI解説を実行しますか？"))return;
  operation(async()=>{
    clearAI();
    notice("ローカルAIで解説を生成中… 初回は時間がかかる場合があります。");
    const data=await request("/v1/dashboard/ai/"+encodeURIComponent(byId("target").value),"POST",{check,allow_local_ai:true});
    byId("ai-meta").textContent=String(data.model)+" · "+String(data.check);
    byId("ai-reference").textContent=String(data.reference_ja??"");
    byId("ai-answer").textContent=String(data.explanation);
    byId("ai-truncated").hidden=data.truncated!==true;
    byId("ai-panel").hidden=false;
    byId("ai-panel").scrollIntoView({block:"nearest"});
    notice("AI解説を生成しました。診断の判定は変更していません。");
  });
}
byId("ai-close").addEventListener("click",clearAI);
function describeChanges(change){
  if(change.baseline)return "初回基準";
  const delta=change.summary_delta||{};
  const sign=n=>n>0?"+"+n:String(n??0);
  return "DANGER "+sign(delta.danger)+" / 未検証 "+sign(delta.unverified)+
    (change.new_matches_count!==undefined?" · 新規一致 "+change.new_matches_count+" 件 · 同一版で非一致 "+change.no_longer_matched_count+" 件 · 不明（増/減） "+change.uncertain_new_count+"/"+change.uncertain_missing_count+" 件 · 構成差分 +"+change.version_observed_count+"/-"+change.version_missing_count+(change.comparison_complete?"":"（比較範囲不完全）"):"");
}
async function refreshHistory(){
  const panel=byId("history-panel"), list=byId("history-rows"), alert=byId("history-alert");
  list.replaceChildren();alert.replaceChildren();
  panel.hidden=!historyEnabled||!byId("target").value;
  if(panel.hidden)return;
  try{
    const data=await request("/v1/dashboard/history/"+encodeURIComponent(byId("target").value));
    for(const item of data.records){
      const tr=element("tr",""), date=element("td",new Date(item.observed_at).toLocaleString("ja-JP"));
      date.append(element("small",item.mode==="dependency-online"?"オンライン依存検査":item.mode==="sast"?"ソースコード静的解析":"通常診断"));
      tr.append(date,element("td",item.summary.pass+" / "+item.summary.warning),element("td",item.summary.danger+" / "+item.summary.unverified),element("td",describeChanges(item.changes)));list.append(tr);
    }
    const latest=data.records.find(r=>r.mode==="dependency-online");
    if(latest && latest.changes.new_matches_count){
      alert.append(element("strong","新たに観測した一致 "+latest.changes.new_matches_count+" 件","warn"));
      for(const entry of latest.changes.new_matches)alert.append(element("p",entry.join(" · ")));
      if(latest.changes.new_matches_count>latest.changes.new_matches.length)alert.append(element("p","表示は先頭50件のみ。"));
    }
    if(latest && latest.changes.version_observed_count){
      alert.append(element("p","新たに観測したバージョン: "+latest.changes.version_observed.map(v=>v.join(" ")).join(", ")));
    }
    if(latest && latest.changes.version_missing_count){
      alert.append(element("p","今回未観測のバージョン（修正の証明ではない）: "+latest.changes.version_missing.map(v=>v.join(" ")).join(", ")));
    }
    if(!data.records.length)alert.append(element("p","保存済みの診断はまだありません。"));
  }catch(e){alert.append(element("p","履歴を取得できませんでした。","bad"));}
}
async function afterScan(message){
  renderReport();await refreshHistory();
  notice(report.history_error?message+" 履歴の保存に失敗しました。":message,!!report.history_error);
}
function download(data,name){
  const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:"application/json"}));
  const link=document.createElement("a");link.href=url;link.download=name;link.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
}
async function operation(fn){
  if(busy)return;
  busy=true;controls();notice("処理中…");
  try{await fn();}catch(e){notice(e.message||"処理に失敗しました。",true);}
  finally{busy=false;controls();}
}
byId("login-form").addEventListener("submit",async event=>{
  event.preventDefault();
  const button=event.target.querySelector("button");
  if(button.disabled)return;
  button.disabled=true;token=byId("token").value.trim();
  try{await refresh();byId("token").value="";byId("login").hidden=true;byId("work").hidden=false;byId("connection").textContent="接続済み";notice("接続しました。");}
  catch(e){token="";notice(e.message,true);}
  finally{button.disabled=false;}
});
byId("logout").addEventListener("click",()=>{
  token="";registrationEnabled=false;historyEnabled=false;aiModel=null;aiChecks=new Set();byId("history-panel").hidden=true;byId("history-rows").replaceChildren();byId("history-alert").replaceChildren();clearReport();byId("work").hidden=true;byId("login").hidden=false;byId("connection").textContent="未接続";byId("token").value="";notice("切断しました。");
});
byId("target").addEventListener("change",()=>operation(async()=>{clearReport();await refreshHistory();notice("対象を変更しました。");}));
byId("filter").addEventListener("change",renderReport);
byId("register-form").addEventListener("submit",event=>{
  event.preventDefault();
  operation(async()=>{
    const body={target_id:byId("id").value.trim(),authorized:byId("authorized").checked,loopback:byId("loopback").checked};
    for(const [key,id] of [["url","url"],["source","source"],["dependency_report","dependency"],["kev_catalog","kev"]]){
      const value=byId(id).value.trim();if(value)body[key]=value;
    }
    const registered=await request("/v1/dashboard/targets","POST",body);
    event.target.reset();await refresh(registered.target);clearReport();notice("許可リストに登録しました。");
  });
});
byId("scan").addEventListener("click",()=>operation(async()=>{
  clearReport();
  report=await request("/v1/audit/"+encodeURIComponent(byId("target").value),"POST");
  await afterScan("診断完了。未検証項目も確認してください。");
}));
byId("sast").addEventListener("click",()=>operation(async()=>{
  clearReport();
  report=await request("/v1/dashboard/sast/"+encodeURIComponent(byId("target").value),"POST");
  await afterScan("静的解析完了。候補は手動で確認してください。");
}));
byId("include-details").addEventListener("change",controls);
byId("online").addEventListener("click",()=>{
  const includeDetails=byId("include-details").checked;
  const includeKev=includeDetails&&byId("include-kev").checked;
  if(!window.confirm("OSV (api.osv.dev) にパッケージの種類・名前・バージョンを送信します。仮想環境・依存ファイルにある非公開パッケージ名も含まれる可能性があります。ソースコード・ファイルパス・認証トークンは送信しません。通信を許可しますか？"+(includeDetails?" 一致した脆弱性IDの詳細も取得します（最大20件）。":"")+(includeKev?" CISAの公開KEVカタログも取得します（パッケージ情報は送信しません）。":"")))return;
  operation(async()=>{
    clearReport();
    report=await request("/v1/dashboard/dependencies/"+encodeURIComponent(byId("target").value),"POST",{allow_network:true,include_details:includeDetails,include_kev:includeKev});
    await afterScan("オンライン依存検査完了。未検証項目も確認してください。");
  });
});
byId("download").addEventListener("click",()=>{if(report)download(report,"jun-audit-"+(report.mode==="dependency-online"?"online-":report.mode==="sast"?"sast-":"")+byId("target").value+".json");});
byId("sbom").addEventListener("click",()=>operation(async()=>{
  const data=await request("/v1/sbom/"+encodeURIComponent(byId("target").value));
  download(data,"jun-sbom-"+byId("target").value+".json");notice("SBOMを生成しました。部品一覧の限界も確認してください。");
}));

byId("history-refresh").addEventListener("click",()=>operation(async()=>{await refreshHistory();notice("履歴を更新しました。");}));
byId("print-report").addEventListener("click",()=>{
  if(!report||busy)return;
  const filter=byId("filter"), previous=filter.value;
  filter.value="all";renderReport();
  window.print();
  filter.value=previous;renderReport();
});
