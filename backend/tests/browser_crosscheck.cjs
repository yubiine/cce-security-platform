const {chromium}=require('/Users/yubin/Projects/ai-path-dashboard/node_modules/playwright');
const assert=require('node:assert/strict');
(async()=>{
 const browser=await chromium.launch({channel:'chrome',headless:true});
 try{
 const page=await browser.newPage({viewport:{width:1440,height:1000}});
 const errors=[];page.on('pageerror',e=>errors.push(e.message));page.on('console',m=>{if(m.type()==='error')errors.push(m.text())});
 await page.goto('http://127.0.0.1:5055/');
 await page.waitForFunction(()=>document.getElementById('total-count').textContent==='15');
 const payload=await (await page.request.get('http://127.0.0.1:5055/api/assessments/latest')).json();
 const caveat=await page.locator('#risk-caveat').innerText();
 assert(caveat.includes('AI 비교: 일치 '+(payload.comparison_summary.match||0)+'건'));
 await page.screenshot({path:'tests/crosscheck-dashboard.png',fullPage:true});
 await page.locator('[data-page="findings"]').click();
 assert.equal(await page.locator('#all-findings tr').count(),15);
 for(const id of ['U-02','U-47','U-48','U-11']){
 await page.locator('#search-input').fill(id);
 await page.locator('.detail-button').first().click();
 const detail=await page.locator('#finding-detail').innerText();
 const c=payload.joined_findings.find(x=>x.item_id===id).comparison;
 assert(detail.includes('AI 위험도 제안 / D 교차검토'));
 assert(detail.includes(c.d_grade));
 if(c.ai_grade)assert(detail.includes(c.ai_grade));
 console.log(id,c.status,c.ai_score,c.d_score);
 }
 await page.screenshot({path:'tests/crosscheck-detail.png',fullPage:true});
 await page.locator('[data-page="report"]').click();
 assert.equal(await page.locator('#report-risk-rows tr').count(),15);
 assert((await page.locator('#report-risk-limit').innerText()).includes('U-47: AI 제안'));
 await page.screenshot({path:'tests/crosscheck-report.png',fullPage:true});
 assert.deepEqual(errors,[]);
 console.log('BROWSER_PASS',JSON.stringify(payload.comparison_summary));
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
