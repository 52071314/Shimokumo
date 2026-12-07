/* WAF 站点接入脚本 · base=https://waf.example.com · 无第三方依赖 */
(function () {
  "use strict";
  var s = document.currentScript;
  if (!s) return;
  var BASE = (s.dataset.wafBase || "https://waf.example.com").replace(/\/$/, "");
  var SITE_KEY = s.dataset.siteKey || "pk_live_LG57KEVPmW3STIMPltLlvQlMM6EBHY_o";
  var MODE = s.dataset.mode || "iframe";
  var TIMEOUT = parseInt(s.dataset.timeout || "7000", 10);
  var FAIL_OPEN = (s.dataset.failOpen || "1") !== "0";
  var HAD = /(?:^|;)\s*waf_ticket=/.test(document.cookie);

  function report(kind, detail) {
    try { var b = JSON.stringify({site:location.hostname,kind:kind,detail:detail});
      if (navigator.sendBeacon) navigator.sendBeacon(BASE+"/telemetry", new Blob([b],{type:"application/json"})); } catch(e){}
  }
  function openChallenge(url) {
    if (MODE === "redirect") { location.href = url; return; }
    var mask = document.createElement("div");
    mask.style.cssText="position:fixed;inset:0;z-index:2147483646;background:rgba(6,8,12,.9);display:grid;place-items:center";
    var f = document.createElement("iframe");
    f.src=url; f.title="安全验证"; f.setAttribute("sandbox","allow-scripts allow-same-origin allow-forms");
    f.style.cssText="width:min(96vw,480px);height:min(88vh,680px);border:0;border-radius:16px;background:#0b0d10";
    mask.appendChild(f); document.body.appendChild(mask);
    var loaded=false; f.onload=function(){loaded=true;};
    setTimeout(function(){ if(!loaded){mask.remove();location.href=url;} },6000);
    window.addEventListener("message", function on(e){
      if(e.data && e.data.type==="waf-pass"){ window.removeEventListener("message",on); mask.remove(); location.reload(); }
    });
  }
  function decide() {
    var u=BASE+"/decision?site="+encodeURIComponent(location.hostname)+"&path="+encodeURIComponent(location.pathname+location.search)+"&ua="+encodeURIComponent(navigator.userAgent);
    var c=typeof AbortController==="function"?new AbortController():null;
    var t=setTimeout(function(){if(c)c.abort();},TIMEOUT);
    fetch(u,{credentials:"include",cache:"no-store",headers:{"X-WAF-Site-Key":SITE_KEY},signal:c?c.signal:undefined})
      .then(function(r){clearTimeout(t);if(!r.ok)throw 0;return r.json();})
      .then(function(d){
        if(d.action==="PASS"){report("pass",{});return;}
        if(d.action==="BLOCK"){location.href=BASE+"/blocked?site="+encodeURIComponent(location.hostname);return;}
        if(d.action==="CHALLENGE"&&d.challenge_url){openChallenge(d.challenge_url);return;}
        if(FAIL_OPEN)report("pass",{failopen:true});
      })
      .catch(function(){clearTimeout(t);report("fail",{});if(!FAIL_OPEN)location.href=BASE+"/blocked?reason=waf_unavailable";});
  }
  if(HAD){report("pass",{ticket:true});}else{decide();}
})();
