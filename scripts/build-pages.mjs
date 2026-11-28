import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { bundleEntry } from './bundle.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

export function buildPages() {
  const htmlTemplate = fs.readFileSync(path.join(repoRoot, 'src/ui/index.html'), 'utf8');
  const css = fs.readFileSync(path.join(repoRoot, 'src/ui/styles.css'), 'utf8');
  const js = bundleEntry('src/ui/app.js');

  // Strict web CSP without 'unsafe-inline' for GitHub Pages deployment
  const pagesCsp = '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'; style-src \'self\'; object-src \'none\'; base-uri \'none\'; form-action \'none\';">';

  const finalHtml = htmlTemplate
    .replace('<!-- CSP_META -->', () => pagesCsp)
    .replace('<!-- STYLES_SLOT -->', () => '<link rel="stylesheet" href="app.css">')
    .replace('<!-- SCRIPT_SLOT -->', () => '<script src="app.js" defer></script>');

  const pagesDir = path.join(repoRoot, 'dist/pages');
  fs.mkdirSync(pagesDir, { recursive: true });
  fs.writeFileSync(path.join(pagesDir, 'index.html'), finalHtml, 'utf8');
  fs.writeFileSync(path.join(pagesDir, 'app.css'), css, 'utf8');
  fs.writeFileSync(path.join(pagesDir, 'app.js'), js, 'utf8');
  fs.writeFileSync(path.join(pagesDir, '.nojekyll'), '', 'utf8');

  return {
    pagesDir,
    files: ['index.html', 'app.css', 'app.js', '.nojekyll']
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const res = buildPages();
  console.log(`Built GitHub Pages bundle in ${path.relative(repoRoot, res.pagesDir)}/ (${res.files.join(', ')})`);
}
