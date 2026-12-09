"use strict";
(() => {
  const $ = id => document.getElementById(id);
  const names = Object.freeze({
    MESSAGE_RATE:"Message rate", BYTE_VOLUME:"Byte volume", REFUSAL_RATE:"Refusals",
    OPAQUE_PAYLOAD_RATE:"Opaque payloads", AUTHENTICATION_FAILURE_RATE:"Authentication failures",
    REPLAY_RATE:"Replay attempts", LARGE_MESSAGE_RATE:"Large messages", TELEMETRY_GAP:"Telemetry gap"
  });
  const gaps = new Set(["INVALID_CONTEXT","UNMONITORED_IDENTITY","INVALID_DECISION","CLOCK_UNAVAILABLE","CLOCK_ROLLBACK"]);
  const keys = ["id","recorded_at","protocol","endpoint","agent","code","threshold","observed","window_seconds","gap_reason"];
  const int = (v,min,max) => Number.isSafeInteger(v) && v >= min && v <= max;
  const isAlias = (v,prefix) => typeof v === "string" && new RegExp("^"+prefix+"-[0-9a-f]{24}$").test(v);
  const valid = r => r && typeof r === "object" && Object.keys(r).length === keys.length &&
    keys.every(k => Object.hasOwn(r,k)) && typeof r.id === "string" && /^[0-9a-f]{32}$/.test(r.id) &&
    int(r.recorded_at,0,253402300799) && ["mcp","a2a"].includes(r.protocol) &&
    isAlias(r.endpoint,"endpoint") && isAlias(r.agent,"agent") && typeof r.code === "string" &&
    Object.hasOwn(names,r.code) && (r.code === "TELEMETRY_GAP" ?
    r.threshold === 0 && r.observed === 0 && r.window_seconds === 0 && gaps.has(r.gap_reason) :
    int(r.threshold,1,1e9) && r.observed === r.threshold && int(r.window_seconds,1,3600) && r.gap_reason === "");
  let report = null, demo = false, page = 0, generation = 0;
  const size = 25;
  function setOptions(el, values, label, labels = {}) {
    el.replaceChildren(new Option(label,""));
    values.forEach(v => el.add(new Option(Object.hasOwn(labels,v)?labels[v]:v,v)));
  }
  function load(value, synthetic) {
    if (!value || value.schema !== "aegissec-agent-soc-v1" ||
        !int(value.generated_at,0,253402300799) || typeof value.truncated !== "boolean" ||
        !Array.isArray(value.events) || value.events.length > 5000 || !value.events.every(valid) ||
        new Set(value.events.map(r => r.id)).size !== value.events.length) throw Error("Invalid or unsupported report.");
    report = {schema:value.schema, generated_at:value.generated_at, truncated:value.truncated,
      events:value.events.map(r => Object.fromEntries(keys.map(k=>[k,r[k]])))};
    demo = synthetic; page = 0;
    $("protocol").value = "";
    setOptions($("code"),Object.keys(names),"All alert types",names);
    setOptions($("agent"),[...new Set(report.events.map(r=>r.agent))].sort(),"All agents");
    $("status").textContent = (demo?"Synthetic demo. ":"Imported report. ") +
      "Generated "+new Date(report.generated_at*1000).toISOString()+". "+
      (report.truncated?"Source export is truncated. ":"")+"Recorded alerts only; not live.";
    render();
  }
  function clear(message) {
    report=null; demo=false; page=0; $("protocol").value="";
    setOptions($("code"),Object.keys(names),"All alert types",names);
    setOptions($("agent"),[],"All agents");
    $("status").textContent=message; render();
  }
  function filtered() {
    return (report?.events || []).filter(r=>(!$("protocol").value||r.protocol===$("protocol").value)&&
      (!$("code").value||r.code===$("code").value)&&(!$("agent").value||r.agent===$("agent").value))
      .sort((a,b)=>b.recorded_at-a.recorded_at||a.id.localeCompare(b.id));
  }
  function render() {
    const rows=filtered(), counts=new Map();
    rows.forEach(r=>counts.set(r.code,(counts.get(r.code)||0)+1));
    $("total").textContent=rows.length;
    $("agents").textContent=new Set(rows.map(r=>r.agent)).size;
    $("auth").textContent=(counts.get("REPLAY_RATE")||0)+(counts.get("AUTHENTICATION_FAILURE_RATE")||0);
    $("gaps").textContent=counts.get("TELEMETRY_GAP")||0;
    $("breakdown").replaceChildren();
    for(const [code,count] of [...counts].sort((a,b)=>b[1]-a[1])){
      const row=document.createElement("div"), label=document.createElement("span"), number=document.createElement("strong");
      label.textContent=names[code]; number.textContent=count; row.append(label,number); $("breakdown").append(row);
    }
    page=Math.max(0,Math.min(page,Math.ceil(rows.length/size)-1));
    $("rows").replaceChildren();
    for(const r of rows.slice(page*size,(page+1)*size)){
      const tr=document.createElement("tr");
      for(const value of [new Date(r.recorded_at*1000).toISOString(),r.agent,r.protocol.toUpperCase(),names[r.code],
        r.code==="TELEMETRY_GAP"?r.gap_reason:r.observed+" / "+r.threshold+" in "+r.window_seconds+"s"]){
        const td=document.createElement("td"); td.textContent=value; tr.append(td);
      } $("rows").append(tr);
    }
    $("page").textContent=rows.length?(page*size+1)+"-"+Math.min((page+1)*size,rows.length)+" of "+rows.length:"0 results";
    $("prev").disabled=page===0; $("next").disabled=(page+1)*size>=rows.length;
    $("download").disabled=!report || demo;
  }
  $("file").addEventListener("change",async()=>{
    const token=++generation, file=$("file").files[0];
    if(!file)return;
    clear("Reading local report...");
    try {
      if(file.size>5000000)throw Error("Report exceeds 5 MB.");
      const value=JSON.parse(await file.text());
      if(token===generation)load(value,false);
    } catch(e){if(token===generation)clear("Import rejected: invalid, unsupported or oversized report.");}
    finally{$("file").value="";}
  });
  $("demo").addEventListener("click",()=>{
    generation++;
    const codes=["REPLAY_RATE","AUTHENTICATION_FAILURE_RATE","OPAQUE_PAYLOAD_RATE","BYTE_VOLUME","TELEMETRY_GAP","MESSAGE_RATE"];
    const events=codes.map((code,i)=>({id:i.toString(16).padStart(32,"0"),recorded_at:1760000000-i*60,
      protocol:i%2?"a2a":"mcp",endpoint:"endpoint-"+"a".repeat(24),agent:"agent-"+(i%3).toString().repeat(24),
      code,threshold:code==="TELEMETRY_GAP"?0:2,observed:code==="TELEMETRY_GAP"?0:2,
      window_seconds:code==="TELEMETRY_GAP"?0:60,gap_reason:code==="TELEMETRY_GAP"?"CLOCK_UNAVAILABLE":""}));
    load({schema:"aegissec-agent-soc-v1",generated_at:1760000000,truncated:false,events},true);
  });
  ["protocol","code","agent"].forEach(id=>$(id).addEventListener("change",()=>{page=0;render();}));
  $("prev").addEventListener("click",()=>{page--;render();});
  $("next").addEventListener("click",()=>{page++;render();});
  $("download").addEventListener("click",()=>{
    if(!report||demo)return;
    const events=filtered(), blob=new Blob([JSON.stringify({...report,truncated:report.truncated||events.length!==report.events.length,events},null,2)],{type:"application/json"});
    const url=URL.createObjectURL(blob), a=document.createElement("a");
    a.href=url;a.download="aegissec-agent-alerts-filtered.json";a.click();
    setTimeout(()=>URL.revokeObjectURL(url),1000);
  });
  clear("No report loaded.");
})();
