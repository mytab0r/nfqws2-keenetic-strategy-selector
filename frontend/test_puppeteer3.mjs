import puppeteer from 'puppeteer-core';

(async () => {
    const browser = await puppeteer.launch({
        executablePath: '/usr/bin/chromium',
        headless: true,
        args: ['--no-sandbox', '--disable-setuid-sandbox']
    });
    const page = await browser.newPage();
    await page.goto('http://127.0.0.1:18093/', { waitUntil: 'networkidle0' });

    // Click the version chip (aria-label="Открыть историю изменений")
    await page.waitForSelector('button[aria-label="Открыть историю изменений"]', { timeout: 5000 });
    await page.click('button[aria-label="Открыть историю изменений"]');

    // Wait for modal
    await page.waitForSelector('div[role="dialog"]', { timeout: 5000 });

    // Check modal content
    const modalVisible = await page.$('div[role="dialog"]') !== null;
    console.log('Modal visible:', modalVisible);

    // Count entries - each entry has a border-b class
    const entries = await page.$$eval('div[role="dialog"] .border-b', els => els.length);
    console.log('Number of entries:', entries);

    // Check source label - use the exact class from TopBar.tsx
    const sourceLabel = await page.$eval('div[role="dialog"] .text-muted.text-right', el => el.textContent).catch(() => null);
    console.log('Source label:', sourceLabel);

    // Screenshot
    await page.screenshot({ path: '/tmp/changelog-modal.png', fullPage: true });
    console.log('Screenshot saved');

    await browser.close();
})();