// Re-render the tray bitmap atlas when the bundled Twemoji font changes.
// For maintainers only. Needs Node, Playwright and a Chromium browser.
//   node scripts/render-tray-flags.cjs [path-to-msedge-or-chrome]
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

async function main() {
  const root = path.resolve(__dirname, '..');
  const source = fs.readFileSync(path.join(root, 'frontend/src/assets/TwemojiCountryFlags.woff2'));
  const browser = await chromium.launch({ executablePath: process.argv[2], args: ['--disable-background-networking', '--disable-sync'] });
  try {
    const page = await browser.newPage();
    await page.route('**/*', route => route.abort());
    const { image, flags } = await page.evaluate(async data => {
      const font = await new FontFace('TrayFlags', 'url(data:font/woff2;base64,' + data + ')').load();
      document.fonts.add(font);
      const canvas = (w, h) => {
        const c = document.createElement('canvas');
        c.width = w;
        c.height = h;
        return c.getContext('2d', { willReadFrequently: true });
      };
      // Rows and columns are the two regional indicators, A-Z. Unsupported
      // sequences render as monochrome letters and leave a transparent cell.
      const sheet = canvas(26 * 48, 26 * 36);
      const ctx = canvas(256, 150);
      ctx.font = '96px TrayFlags';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      const flags = [];
      for (let a = 0; a < 26; a++) for (let b = 0; b < 26; b++) {
        ctx.clearRect(0, 0, 256, 150);
        ctx.fillText(String.fromCodePoint(0x1f1e6 + a, 0x1f1e6 + b), 128, 75);
        const { data: pixels } = ctx.getImageData(0, 0, 256, 150);
        let x0 = 256, x1 = -1, y0 = 150, y1 = -1, color = 0;
        for (let i = 0; i < pixels.length; i += 4) {
          if (!pixels[i + 3]) continue;
          const x = (i / 4) % 256, y = Math.floor(i / 1024);
          x0 = Math.min(x0, x); x1 = Math.max(x1, x);
          y0 = Math.min(y0, y); y1 = Math.max(y1, y);
          if (pixels[i] !== pixels[i + 1] || pixels[i] !== pixels[i + 2]) color++;
        }
        if (color < 100 || x1 - x0 >= 140) continue;
        flags.push(String.fromCharCode(a + 65, b + 65));
        sheet.drawImage(ctx.canvas, x0, y0, x1 - x0 + 1, y1 - y0 + 1, b * 48, a * 36, 48, 36);
      }
      return { image: sheet.canvas.toDataURL('image/png').split(',')[1], flags };
    }, source.toString('base64'));
    console.log(flags.length, flags.join(' '));
    if (flags.length < 245 || flags.length > 265 || !['RU','DE','SE','GB','JP','EU','UN'].every(c => flags.includes(c))) {
      throw new Error('Unexpected Twemoji coverage');
    }
    fs.writeFileSync(path.join(root, 'build/windows/tray-flags.png'), Buffer.from(image, 'base64'));
  } finally {
    await browser.close();
  }
}
main().catch(e => { console.error(e); process.exitCode = 1; });
