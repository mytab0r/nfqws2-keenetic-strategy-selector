import puppeteer from 'puppeteer-core';

const executablePath = '/usr/bin/chromium';
const browser = await puppeteer.launch({
  executablePath,
  headless: true,
  args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage']
});

const page = await browser.newPage();
await page.setViewport({ width: 1280, height: 800 });
await page.goto('http://127.0.0.1:18093/awg2', { waitUntil: 'networkidle2' });
await new Promise(r => setTimeout(r, 3000));

// Check page content
const html = await page.content();
console.log('Page loaded, checking for routing tab...');

// Find routing tab using evaluate with XPath
const routingTab = await page.evaluateHandle(() => {
  const xpath = '//button[contains(text(), "Маршрутизация")] | //a[contains(text(), "Маршрутизация")] | //*[@role="tab"][contains(text(), "Маршрутизация")]';
  const result = document.evaluate(xpath, document, null, XPathResult.FIRST_ORDERED_NODE_TYPE, null);
  return result.singleNodeValue;
});

if (routingTab && await routingTab.jsonValue()) {
  console.log('Found routing tab via XPath, clicking...');
  await routingTab.click();
  await new Promise(r => setTimeout(r, 1000));
} else {
  // Try different selectors
  const tabs = await page.$$('[role="tab"], button, a');
  for (const tab of tabs) {
    const text = await tab.evaluate(el => el.textContent);
    if (text && text.includes('Маршрутизация')) {
      console.log('Found routing tab via text:', text);
      await tab.click();
      await new Promise(r => setTimeout(r, 1000));
      break;
    }
  }
}

// Check for horizontal scroll
const hasHorizontalScroll = await page.evaluate(() => document.body.scrollWidth > window.innerWidth);
console.log('1280px - horizontal scroll:', hasHorizontalScroll);
await page.screenshot({ path: '/tmp/uicheck-1280.png', fullPage: true });

await page.setViewport({ width: 375, height: 800 });
await new Promise(r => setTimeout(r, 500));
const hasHorizontalScroll375 = await page.evaluate(() => document.body.scrollWidth > window.innerWidth);
console.log('375px - horizontal scroll:', hasHorizontalScroll375);
await page.screenshot({ path: '/tmp/uicheck-375.png', fullPage: true });

await browser.close();
console.log('Screenshots saved to /tmp/uicheck-1280.png and /tmp/uicheck-375.png');