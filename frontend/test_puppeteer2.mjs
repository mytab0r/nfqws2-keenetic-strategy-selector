import puppeteer from 'puppeteer-core';

(async () => {
    const browser = await puppeteer.launch({
        executablePath: '/usr/bin/chromium',
        headless: true,
        args: ['--no-sandbox', '--disable-setuid-sandbox']
    });
    const page = await browser.newPage();
    await page.goto('http://127.0.0.1:18093/', { waitUntil: 'networkidle0' });

    // Wait for the page to fully render
    await new Promise(r => setTimeout(r, 2000));

    // Dump all buttons with their attributes
    const buttons = await page.$$eval('button', btns => btns.map(b => ({
        text: b.textContent?.trim(),
        title: b.title,
        ariaLabel: b.getAttribute('aria-label'),
        className: b.className
    })));
    console.log('All buttons:', JSON.stringify(buttons, null, 2));

    await browser.close();
})();