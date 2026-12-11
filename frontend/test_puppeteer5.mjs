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

    // Wait for modal and entries to load
    await page.waitForSelector('div[role="dialog"]', { timeout: 5000 });
    await page.waitForSelector('div[role="dialog"] .border-b', { timeout: 5000 });
    await new Promise(r => setTimeout(r, 1000));

    // Get modal inner HTML
    const modalHtml = await page.$eval('div[role="dialog"]', el => el.innerHTML);
    console.log('Modal HTML length:', modalHtml.length);

    // Check for source label
    const hasCacheLabel = modalHtml.includes('данные кэшированы');
    const hasEmbeddedLabel = modalHtml.includes('взято из сборки');
    console.log('Has "данные кэшированы":', hasCacheLabel);
    console.log('Has "взято из сборки":', hasEmbeddedLabel);

    // Search for text-[11px] or text-muted text-right
    const hasSourceDiv = modalHtml.includes('text-\\[11px\\]') || modalHtml.includes('text-right mb-2');
    console.log('Has source div class:', hasSourceDiv);

    // Dump first 5000 chars of modal HTML
    console.log('Modal HTML (first 5000):', modalHtml.substring(0, 5000));

    // Screenshot
    await page.screenshot({ path: '/tmp/changelog-modal.png', fullPage: true });
    console.log('Screenshot saved');

    await browser.close();
})();