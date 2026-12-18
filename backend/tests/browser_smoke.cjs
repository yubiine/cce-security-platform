/** End-to-end SECURECHECK smoke test on Mac (uses existing Chrome, no package install). */
const {chromium}=require('/Users/yubin/Projects/ai-path-dashboard/node_modules/playwright');
(async()=>{
 const browser=await chromium.launch({channel:'chrome',headless:true});
 try {
  const page=await browser.newPage({viewport:{width:1440,height:1000}});
  const errors=[];page.on('pageerror',e=>errors.push(e.message));
  page.on('console',m=>{if(m.type()==='error')errors.push('console:'+m.text())});
  await page.goto('http://127.0.0.1:5055/',{waitUntil:'domcontentloaded',timeout:20000});
  await page.waitForFunction(()=>document.getElementById('total-count').textContent==='15',{timeout:20000});
  console.log('BROWSER_INITIAL',JSON.stringify({title:await page.title(),total:await page.locator('#total-count').innerText(),bad:await page.locator('#bad-count').innerText(),high:await page.locator('#risk-high').innerText(),source:await page.locator('#source-name').innerText(),mode:await page.locator('#data-mode').innerText(),ai:await page.locator('#provenance-note').innerText()}));
  await page.locator('[data-page="findings"]').click();
  console.log('BROWSER_FINDINGS',{rows:await page.locator('#all-findings tr').count(),count:await page.locator('#list-count').innerText()});
  await page.locator('#search-input').fill('U-02');
  console.log('BROWSER_FILTER',await page.locator('#all-findings tr').count());
  await page.locator('.detail-button').first().click();
  console.log('BROWSER_DETAIL',(await page.locator('#finding-detail').innerText()).slice(0,120));
  await page.locator('[data-page="report"]').click();
  console.log('BROWSER_REPORT',JSON.stringify({rows:await page.locator('#report-risk-rows tr').count(),qa:(await page.locator('#report-qa-summary').innerText()).slice(0,145),source:await page.locator('#report-provenance').innerText()}));
  await page.locator('[data-page="dashboard"]').click();
  console.log('BROWSER_TRIGGER_SCAN_START');
  await page.locator('#scan-button').click();
  await page.waitForFunction(()=>!document.getElementById('scan-button').disabled,{timeout:120000});
  const status=await (await page.request.get('http://127.0.0.1:5055/api/health')).json();
  console.log('BROWSER_TRIGGER_SCAN_AFTER',JSON.stringify({mode:await page.locator('#data-mode').innerText(),source:await page.locator('#source-name').innerText(),scanSource:status.scan_source,scanId:status.scan_id,provenance:await page.locator('#provenance-note').innerText()}));
  await page.locator('[data-page="report"]').click();
  console.log('BROWSER_POSTSCAN_REPORT',JSON.stringify({qa:(await page.locator('#report-qa-summary').innerText()).slice(0,230),source:await page.locator('#report-provenance').innerText()}));
  await page.screenshot({path:'/Users/yubin/Projects/cce-security-platform/backend/tests/dashboard-api-browser-smoke.png',fullPage:true});
  console.log('BROWSER_ERRORS',JSON.stringify(errors));
  if(errors.length)throw Error('Browser console errors');
  if(status.scan_source!=='vm_live')throw Error('Scan was not persisted as VM live');
  const qa=await page.locator('#report-qa-summary').innerText();
  if(!qa.includes('현재 새 스캔에는 해당 QA 검증이 적용되지 않으며'))throw Error('QA was incorrectly claimed for new scan');
  console.log('BROWSER_E2E_PASS');
 } finally {await browser.close()}
})().catch(e=>{console.error('BROWSER_TEST_FAILED',e.stack);process.exitCode=1});
