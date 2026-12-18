const state = { data: null, analysis: null, risk: null, asset: null, qa: null, selectedId: null, staleAi: [], scanId: null, scanSource: null, qaApplies: false, apiConnected: false, busy: false };
const $ = (id) => document.getElementById(id);
const statusMeta = {
  "양호": { cls: "good", color: "#16865b" }, "취약": { cls: "bad", color: "#d94b55" },
  "수동확인필요": { cls: "manual", color: "#d69b36" }, "점검오류": { cls: "error", color: "#7c6acb" }, "해당없음": { cls: "na", color: "#8792a2" }
};
const statusLabel = (s) => ({"수동확인필요":"수동 확인 필요", "점검오류":"점검 오류", "해당없음":"해당 없음"}[s] || s || "미분류");
const escapeHtml = (value) => String(value ?? "-").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const severityText = (value) => value === null || value === undefined ? "-" : `심각도 ${value}`;
const riskScoreText = (x) => x && x.risk_score !== null && x.risk_score !== undefined ? `${x.risk_score}점` : "미산정";
function toast(message) { const el=$("toast"); el.textContent=message; el.classList.add("show"); clearTimeout(toast.timer); toast.timer=setTimeout(()=>el.classList.remove("show"),3000); }
function countStatus(items,status){return items.filter(x=>x.status===status).length;}
function normalizeScan(data){if(!data||!Array.isArray(data.details)||!data.scan_metadata)throw new Error("진단 JSON 구조가 올바르지 않습니다.");data.details=data.details.map(x=>({...x,cce_display:x.official_cce_id||x.reference_cce_id||"미확인"}));return data;}
function normalizeAnalysis(data){if(!data||!Array.isArray(data.analyses))throw new Error("AI 분석 JSON 구조가 올바르지 않습니다.");return data;}
function joinAnalysis(){
  const byId=new Map((state.analysis?.analyses||[]).map(x=>[x.item_id,x])); state.staleAi=(state.analysis?.excluded||[]).map(x=>({item_id:x.item_id,reason:x.reason}));
  const riskById=new Map((state.risk?.details||[]).map(x=>[x.item_id,x]));
  state.data.details=state.data.details.map(item=>{
    const candidate=byId.get(item.item_id);
    // API/server checks both status and observation; block mismatching local/historical analyses.
    const validAi=candidate&&candidate.status===item.status&&candidate.current_value===item.current_value?candidate:null;
    if(candidate&&!validAi)state.staleAi.push({item_id:item.item_id,reason:"분석 대상의 설정값/상태 불일치"});
    return {...item,ai:validAi,aiStale:state.staleAi.some(x=>x.item_id===item.item_id),risk:riskById.get(item.item_id)||null,comparison:state.comparisons?.get(item.item_id)};
  });
}
function setSource(name,message){$("source-name").textContent=name;$("source-status").textContent=message;}
function statusBadge(status){const meta=statusMeta[status]||{cls:"manual"};return `<span class="status status-${meta.cls}">${escapeHtml(statusLabel(status))}</span>`;}
function riskBadge(item){const g=item?.risk?.risk_grade;if(!g)return '<span class="risk-tag muted">미산정</span>';const cls=g.includes('High')?'high':g.includes('Medium')?'medium':g.includes('Low')?'low':g==='양호'?'good':'muted';return `<span class="risk-tag ${cls}">${escapeHtml(g)}</span>`;}
function renderAll(){
 const data=state.data,items=data.details,meta=data.scan_metadata;const counts=Object.fromEntries(Object.keys(statusMeta).map(s=>[s,countStatus(items,s)]));
 $("target-host").textContent=meta.target_host||"-";$("total-count").textContent=items.length;$("good-count").textContent=counts["양호"];$("bad-count").textContent=counts["취약"];$("manual-count").textContent=counts["수동확인필요"];$("error-count").textContent=counts["점검오류"];$("na-count").textContent=counts["해당없음"];
 $("donut-total").textContent=items.length;const total=items.length||1;let acc=0;const stops=Object.entries(statusMeta).map(([s,m])=>{const start=acc;acc+=counts[s]/total*100;return `${m.color} ${start}% ${acc}%`;});$("donut-chart").style.background=`conic-gradient(${stops.join(",")})`;
 $("status-legend").innerHTML=Object.entries(statusMeta).map(([s,m])=>`<div class="legend-row"><i class="legend-dot" style="background:${m.color}"></i>${escapeHtml(statusLabel(s))}<strong>${counts[s]}건</strong></div>`).join("");
 renderCategories(items);
 $("top-findings").innerHTML=items.filter(x=>x.status==="취약").map(row=>`<tr><td><strong>${escapeHtml(row.item_id)}</strong></td><td>${escapeHtml(row.title)}</td><td>${escapeHtml(row.category)}</td><td>${statusBadge(row.status)}</td><td>${escapeHtml(severityText(row.severity))}</td><td>${escapeHtml(riskScoreText(row.risk))}</td><td>${riskBadge(row)}</td></tr>`).join("")||'<tr><td colspan="7">취약 항목이 없습니다.</td></tr>';
 renderAssetAndRisk();populateCategoryFilter(items);renderFindings();renderReport();
}
const comparisonLabel = c => ({match:"일치",mismatch:"불일치 · 검토 필요",needs_review:"추가 확인 필요",not_analyzed:"AI 위험도 미실행",not_applicable:"비교 제외"}[c?.status]||"미실행");
function comparisonText(c){return `AI 제안: ${c?.ai_grade||"미산정"} (${c?.ai_score??"-"}점) / D 기준: ${c?.d_grade||"-"} / ${comparisonLabel(c)}`;}
function renderAssetAndRisk(){
 const a=state.asset||state.risk?.asset||{};$("asset-grade").textContent=`${a.asset_grade||"-"} (${a.importance_value??"-"}점)`;$("asset-cia").textContent=`CIA ${a.confidentiality??"-"}+${a.integrity??"-"}+${a.availability??"-"} = ${a.cia_total??"-"}`;$("asset-host").textContent=`${a.asset_id||"-"} · ${a.host||state.data.scan_metadata.target_host||"-"}`;
 const rows=state.data.details;const high=rows.filter(x=>x.risk?.risk_grade?.includes('High')).length,med=rows.filter(x=>x.risk?.risk_grade?.includes('Medium')).length,low=rows.filter(x=>x.risk?.risk_grade?.includes('Low')).length,pending=rows.filter(x=>['수동확인필요','점검오류'].includes(x.status)).length;
 $("risk-high").textContent=high;$("risk-medium").textContent=med;$("risk-low").textContent=low;$("risk-pending").textContent=pending;
 $("risk-caveat").textContent=`위험점수는 취약 항목에 한해 자산 중요도(${a.importance_value??"-"}) × 최신 진단 심각도로 API에서 산정했습니다. 심각도 공식 검증은 미완료로 잠정 결과입니다. AI 비교: 일치 ${rows.filter(x=>x.comparison?.status==="match").length}건 / 불일치 ${rows.filter(x=>x.comparison?.status==="mismatch").length}건. D 기준은 유지합니다.`;
}
function renderCategories(items){const groups={};items.filter(x=>x.status==="취약").forEach(x=>groups[x.category]=(groups[x.category]||0)+1);const entries=Object.entries(groups).sort((a,b)=>b[1]-a[1]),max=Math.max(1,...entries.map(x=>x[1]));$("category-chart").innerHTML=entries.length?entries.map(([name,n])=>`<div class="bar-row"><span>${escapeHtml(name)}</span><div class="bar-track"><div class="bar-fill" style="width:${n/max*100}%"></div></div><strong class="bar-value">${n}</strong></div>`).join(""):'<div class="detail-placeholder">취약 항목이 없습니다.</div>';}
function populateCategoryFilter(items){const select=$("category-filter"),current=select.value,cats=[...new Set(items.map(x=>x.category).filter(Boolean))].sort();select.innerHTML='<option value="all">모든 분야</option>'+cats.map(c=>`<option value="${escapeHtml(c)}">${escapeHtml(c)}</option>`).join("");if(cats.includes(current))select.value=current;}
function filteredItems(){const q=$("search-input").value.trim().toLowerCase(),status=$("status-filter").value,category=$("category-filter").value;return state.data.details.filter(x=>{const hay=[x.item_id,x.cce_display,x.title,x.category,x.current_value,x.standard_value,x.evidence].join(" ").toLowerCase();return(!q||hay.includes(q))&&(status==="all"||x.status===status)&&(category==="all"||x.category===category);});}
function renderFindings(){const rows=filteredItems();$("list-count").textContent=`${rows.length}개 항목`;$('empty-state').hidden=rows.length!==0;$("all-findings").innerHTML=rows.map(x=>`<tr><td><strong>${escapeHtml(x.item_id)}</strong><br><small>${escapeHtml(x.cce_display)}</small></td><td>${escapeHtml(x.title)}</td><td>${escapeHtml(x.category)}</td><td>${statusBadge(x.status)}</td><td>${escapeHtml(severityText(x.severity))}</td><td>${escapeHtml(riskScoreText(x.risk))}</td><td>${riskBadge(x)}</td><td><button class="text-button detail-button" data-id="${escapeHtml(x.item_id)}">상세 보기</button></td></tr>`).join("");}
function listBlock(value,emptyText){if(!Array.isArray(value)||!value.length)return `<p>${escapeHtml(emptyText)}</p>`;return `<ul>${value.map(v=>`<li>${escapeHtml(v)}</li>`).join("")}</ul>`;}
function showDetail(id){const item=state.data.details.find(x=>x.item_id===id);if(!item)return;state.selectedId=id;const ai=item.ai;let aiHtml;
 if(item.aiStale)aiHtml='<div class="detail-field wide"><small>AI 분석 연결 상태</small><p>현재 스캔에 연결할 수 없는 과거 분석이 제외되었습니다. 최신 진단 증적을 기준으로 재분석해야 합니다.</p></div>';
 else if(!ai)aiHtml='<div class="detail-field wide"><small>AI 분석</small><p>현재 항목에 연결 가능한 AI 분석 결과가 없습니다.</p></div>';
 else if(ai.decision==='needs_review')aiHtml=`<div class="detail-field wide"><small>AI 분석 판정</small><p><strong>추가 확인 필요</strong></p><p>현재 증적만으로 원인이나 개선 조치를 확정하지 않습니다.</p></div><div class="detail-field wide"><small>추가 확인 사항</small>${listBlock(ai.additional_checks,"관리자 권한과 추가 증적을 확보한 뒤 수동 확인이 필요합니다.")}</div>`;
 else aiHtml=`<div class="detail-field wide"><small>AI 분석 원인</small><p>${escapeHtml(ai.cause||"분석 원인 미제공")}</p></div><div class="detail-field wide"><small>AI 개선 권고</small>${listBlock(ai.remediation,"개선 권고가 제공되지 않았습니다.")}</div><div class="detail-field wide"><small>추가 확인 사항</small>${listBlock(ai.additional_checks,"별도 추가 확인 사항이 없습니다.")}</div>`;
 const r=item.risk||{};const riskHtml=`<div class="detail-field"><small>위험평가</small><strong>${escapeHtml(riskScoreText(r))} · ${escapeHtml(r.risk_grade||"미산정")}</strong><p>자산 중요도 ${escapeHtml(r.asset_importance??"-")} × 심각도 ${escapeHtml(r.severity??"-")}</p></div>`;
 $("finding-detail").innerHTML=`<div class="detail-grid"><div class="detail-field"><small>점검 항목</small><strong>${escapeHtml(item.item_id)} · ${escapeHtml(item.title)}</strong></div><div class="detail-field"><small>진단 판정 / 심각도</small><strong>${statusBadge(item.status)} &nbsp; ${escapeHtml(severityText(item.severity))}</strong></div>${riskHtml}<div class="detail-field wide"><small>AI 위험도 제안 / D 교차검토</small><strong>${escapeHtml(comparisonText(item.comparison))}</strong><p>${escapeHtml(item.comparison?.reason||"AI 제안 근거 없음")}</p><p>${escapeHtml(item.comparison?.verification||"")}</p><p>D 기준 점수는 변경하지 않습니다. 일치는 정확성 인증이 아닙니다.</p><p>AI 규칙 검증: ${escapeHtml(({passed:"통과",failed:"실패"}[item.comparison?.validation]||"미실행"))} · 시도 ${escapeHtml(item.comparison?.attempts??"-")}회</p></div><div class="detail-field"><small>CCE 식별 정보</small><strong>${escapeHtml(item.cce_display)}</strong><p>${item.official_cce_id?"공식 CCE ID":"참조 CCE ID (공식 Ubuntu 매핑으로 단정하지 않음)"}</p></div><div class="detail-field"><small>분야</small><strong>${escapeHtml(item.category)}</strong></div><div class="detail-field wide"><small>현재 설정값</small><p>${escapeHtml(item.current_value)}</p></div><div class="detail-field wide"><small>기준 설정값</small><p>${escapeHtml(item.standard_value)}</p></div><div class="detail-field wide"><small>점검 증적</small><p>${escapeHtml(item.evidence)}</p></div>${aiHtml}<div class="detail-field wide"><small>진단 담당자 권고</small><p>${escapeHtml(item.recommendation||"B팀 진단 JSON에 별도 권고사항이 포함되어 있지 않습니다.")}</p></div></div>`;}
function renderReport(){const data=state.data,items=data.details,meta=data.scan_metadata,counts=Object.fromEntries(Object.keys(statusMeta).map(s=>[s,countStatus(items,s)]));
 $("report-host").textContent=meta.target_host||"-";$("report-os").textContent=meta.os||"-";$("report-time").textContent=scanTimeDisplay();
 $("report-summary-text").textContent=`${meta.target_host||"대상 서버"} (${meta.os||"OS 정보 없음"})의 ${items.length}개 항목: 양호 ${counts["양호"]}, 취약 ${counts["취약"]}, 수동 확인 ${counts["수동확인필요"]}, 점검 오류 ${counts["점검오류"]}, 해당 없음 ${counts["해당없음"]}.`;
 $("report-stats").innerHTML=[["전체 진단",items.length],["양호",counts["양호"]],["취약",counts["취약"]],["수동 확인",counts["수동확인필요"]],["점검 오류",counts["점검오류"]],["해당 없음",counts["해당없음"]]].map(([l,n])=>`<div class="report-stat"><small>${l}</small><strong>${n}</strong></div>`).join("");
 $("report-risk-method").textContent=`자산 ${state.asset?.asset_id||state.risk?.asset?.asset_id||"SV-01"} 중요도 ${state.asset?.importance_value??state.risk?.asset?.importance_value??3} × 취약점 심각도. 등급: 6~9 상, 3~4 중, 1~2 하. 양호는 0점, 수동 확인·점검 오류·해당 없음은 미산정 처리.`;
 $("report-risk-rows").innerHTML=items.map(x=>`<tr><td>${escapeHtml(x.item_id)}</td><td>${escapeHtml(statusLabel(x.status))}</td><td>${escapeHtml(x.severity)}</td><td>${escapeHtml(riskScoreText(x.risk))}</td><td>${escapeHtml(x.risk?.risk_grade||"미산정")}</td><td>${escapeHtml(x.risk?.priority??"-")}</td></tr>`).join("");
 $("report-risk-limit").textContent="주의: D팀 위험평가기준표의 심각도 최종 검증은 완료되지 않았습니다. 위험점수는 최신 진단 JSON의 severity를 이용한 잠정 산정 결과이며 발생 가능성·보완통제는 포함하지 않습니다. AI 비교는 독립 제안이며 D 점수를 변경하지 않습니다.";
 $("report-risk-limit").textContent+=" "+items.filter(x=>x.status==="취약").map(x=>x.item_id+": "+comparisonText(x.comparison)).join(" | ");
 $("report-findings").innerHTML=items.map(x=>`<tr><td>${escapeHtml(x.item_id)} · ${escapeHtml(x.title)}</td><td>${statusBadge(x.status)}</td><td>${escapeHtml(x.ai?.cause||(x.ai?.decision==='needs_review'?"추가 확인 필요":x.aiStale?"이전 분석과 판정 불일치":"-"))}</td><td>${escapeHtml((x.ai?.remediation||[]).join(" / ")||"-")}</td></tr>`).join("");
 const q=state.qa||{};const qaText=`2026-12-14 과거 QA 재현성 검증: B팀 v2.2 원본과 D팀 재실행 결과 ${q.matched_items??"-"}/${q.total_items??"-"}개 판정 일치 (${q.match_rate??"-"}%). 진단 정확도 100%를 의미하지 않습니다.`;
 $("report-qa-summary").textContent=state.qaApplies?qaText:`${qaText} 현재 새 스캔에는 해당 QA 검증이 적용되지 않으며, 신규 QA 검증이 필요합니다.`;
 $("report-provenance").textContent=`자료 출처: ${state.scanSource==="vm_live"?"Ubuntu VM 직접 진단":"과거 B v2.2 스냅샷"} | 스캔 ID: ${state.scanId||"-"} | 분석 출처: ${analysisSourceText()}`;
 $("report-data-origin").textContent=`${state.scanSource==="vm_live"?"실제 Ubuntu VM 진단":"과거 진단 스냅샷"} 결과에 대한 보고서입니다.`;
 $("report-ai-provenance").textContent=`AI 분석 자료: ${analysisSourceText()}. 과거 결과는 최신 AI 추론으로 간주하지 않습니다.`;
}
function switchPage(page){document.querySelectorAll(".page").forEach(x=>x.classList.toggle("active",x.id===`page-${page}`));document.querySelectorAll(".nav-link").forEach(x=>x.classList.toggle("active",x.dataset.page===page));const titles={dashboard:"보안 진단 대시보드",findings:"취약점 진단 목록",report:"보안 진단 보고서"};$("page-title").textContent=titles[page]||titles.dashboard;window.scrollTo({top:0,behavior:"smooth"});}
function scanTimeDisplay(){
  const raw=state.data?.scan_metadata?.scan_time||"-";
  // The existing cce-lab-01 VM uses UTC; retain B's raw time in JSON.
  if(state.scanSource!=="vm_live")return raw;
  const instant=new Date(raw.replace(" ","T")+"Z");
  if(Number.isNaN(instant.getTime()))return `${raw} (VM UTC)`;
  const formatted=new Intl.DateTimeFormat("sv-SE",{timeZone:"Asia/Seoul",year:"numeric",month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit",second:"2-digit",hourCycle:"h23"}).format(instant);
  return `${formatted} KST (VM UTC 원본: ${raw})`;
}
function analysisSourceText(){
  const source=state.analysis?.source;
  if(source==="ollama_generated_for_current_scan"){
    const rows=state.analysis?.analyses||[];
    const llm=rows.filter(x=>x.analysis_method==="ollama").length;
    const rules=rows.filter(x=>x.analysis_method==="rule_grounded").length;
    const review=rows.filter(x=>x.decision==="needs_review").length;
    return `현재 스캔 ${state.analysis?.model||"Ollama"} (LLM 추론 ${llm}건 · 기준 기반 ${rules}건 · 추가 확인 ${review}건)`;
  }
  if(source==="historical_compatible_only")return "이전 v2.1 중 관측값 일치 항목만 참고";
  if(source==="not_analyzed")return "현재 스캔 AI 분석 미실행";
  return "AI 분석 결과 없음";
}
function updateProvenance(){
  const live=state.scanSource==="vm_live";
  $("data-mode").textContent=live?"● VM 직접 진단":"● 과거 스냅샷";
  const who=live?"Ubuntu VM 현재 진단":"B v2.2 과거 스냅샷";
  setSource(who,`D 기준 재계산 · AI ${state.analysis?.analyses?.length??0}개`);
  $("provenance-note").textContent=`${analysisSourceText()} | ${state.qaApplies?"D 과거 QA 적용":"현재 스캔 QA 미검증"} | 스캔 ${scanTimeDisplay()}`;
}
async function fetchApi(url, options={}){
  const response=await fetch(url,{cache:"no-store",...options});
  const body=await response.json().catch(()=>({}));
  if(!response.ok)throw new Error(body.message||`HTTP ${response.status}`);
  return body;
}
async function loadDefault(){
  try{
    const payload=await fetchApi("/api/assessments/latest");
    if(!payload.scan||!payload.risk_assessment||!payload.qa||!payload.analysis)throw new Error("통합 API 응답이 누락되었습니다.");
    const scan=normalizeScan(payload.scan);
    const ai=normalizeAnalysis(payload.analysis);
    if(!Array.isArray(payload.risk_assessment.details)||payload.risk_assessment.details.length!==scan.details.length)throw new Error("진단과 위험평가 항목 수가 일치하지 않습니다.");
    // Commit all views together so a failed request cannot mix different scans.
    state.comparisons=new Map((payload.joined_findings||[]).map(x=>[x.item_id,x.comparison]));state.data=scan;state.analysis=ai;state.risk=payload.risk_assessment;
    state.asset=payload.asset||state.risk.asset;state.qa=payload.qa.reference_result||{};
    state.qaApplies=payload.qa.applies_to_current_scan===true;
    state.scanId=payload.scan_id;state.scanSource=payload.scan_source;state.apiConnected=true;
    joinAnalysis();updateProvenance();renderAll();
    if(state.selectedId)showDetail(state.selectedId);
  }catch(err){
    if(!state.data){setSource("API 연결 실패","Flask 서버 상태 확인");$("data-mode").textContent="● API 연결 실패";}
    else setSource("이전 조회 결과","최신 데이터 불러오기 실패");
    toast(`통합 API 조회 실패: ${err.message}`);
  }
}
function setBusy(busy){
  state.busy=busy;
  for(const id of ["scan-button","analyze-button","refresh-button"]){$(id).disabled=busy;}
}
async function performAction(path,label){
  if(state.busy)return;
  if(!state.apiConnected){toast("API 연결을 먼저 확인하세요.");return;}
  setBusy(true);setSource(label,"실행 중 — 결과를 확인하고 있습니다.");
  try{
    const result=await fetchApi(path,{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"});
    await loadDefault();
    toast(path==="/api/scans"?"Ubuntu VM 진단 완료. 위험평가를 갱신했습니다.":"현재 스캔 AI 분석 결과를 반영했습니다.");
  }catch(err){
    updateProvenance();toast(`${label} 실패: ${err.message}`);
  }finally{setBusy(false);}
}
$("refresh-button").addEventListener("click",()=>{if(!state.busy)loadDefault();});
$("scan-button").addEventListener("click",()=>performAction("/api/scans","서버 취약점 진단"));
$("analyze-button").addEventListener("click",()=>performAction("/api/analyses","AI 개선안 생성"));
document.querySelectorAll(".nav-link").forEach(x=>x.addEventListener("click",()=>switchPage(x.dataset.page)));document.querySelectorAll("[data-goto]").forEach(x=>x.addEventListener("click",()=>switchPage(x.dataset.goto)));
$("search-input").addEventListener("input",renderFindings);$("status-filter").addEventListener("change",renderFindings);$("category-filter").addEventListener("change",renderFindings);$("all-findings").addEventListener("click",e=>{const btn=e.target.closest(".detail-button");if(btn)showDetail(btn.dataset.id);});$("print-button").addEventListener("click",()=>{switchPage("report");window.print();});$("report-print").addEventListener("click",()=>window.print());loadDefault();
