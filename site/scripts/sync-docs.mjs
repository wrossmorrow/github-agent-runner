import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteDir = path.resolve(__dirname, '..');
const repoRoot = path.resolve(siteDir, '..');
const srcDocsDir = path.join(repoRoot, 'docs');
const dstDocsDir = path.join(siteDir, 'docs');

const REPO_BLOB_BASE = 'https://github.com/wrossmorrow/github-agent-runner/blob/main/';

const PREFERRED_ORDER = [
  'REUSABLE_WORKFLOWS',
  'ONBOARDING',
  'ARCHITECTURE',
  'KIND_TESTING',
];

function humanizeSlug(slug) {
  return slug
    .replace(/[-_]+/g, ' ')
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

function extractTitle(markdown, fallbackSlug) {
  const lines = markdown.split(/\r?\n/);
  let inFence = false;
  for (const line of lines) {
    if (/^\s*(```|~~~)/.test(line)) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;
    const match = line.match(/^#\s+(.+?)\s*$/);
    if (match) {
      return match[1].replace(/`([^`]+)`/g, '$1').trim();
    }
  }
  return humanizeSlug(fallbackSlug);
}

/**
 * Rewrite GitHub-relative `](../foo)` links to blob URLs and escape raw `{{ }}`
 * in Markdown prose outside fenced code blocks and inline code spans so VitePress
 * does not attempt Vue template interpolation on GitHub Actions expressions.
 */
function transformMarkdown(markdown) {
  const lines = markdown.split(/\r?\n/);
  const out = [];
  let inFence = false;
  let fenceMarker = '';

  for (const line of lines) {
    const fenceMatch = line.match(/^\s*(```+|~~~+)/);
    if (fenceMatch) {
      const marker = fenceMatch[1].slice(0, 3);
      if (!inFence) {
        inFence = true;
        fenceMarker = marker;
      } else if (marker === fenceMarker) {
        inFence = false;
        fenceMarker = '';
      }
      out.push(line);
      continue;
    }

    if (inFence) {
      out.push(line);
      continue;
    }

    // Rewrite `](../something)` links on markdown text outside fences.
    let updated = line.replace(
      /\]\(\.\.\/([^)\s]+)\)/g,
      (_, target) => `](${REPO_BLOB_BASE}${target})`
    );

    // Protect inline code spans: add `v-pre` when a backtick span contains `{{`/`}}`
    // so Vue does not evaluate GitHub Actions expressions during SSR/compilation.
    const parts = updated.split(/(`[^`]*`)/g);
    updated = parts
      .map((part, idx) => {
        if (idx % 2 === 1) {
          if (part.includes('{{') || part.includes('}}')) {
            const inner = part
              .slice(1, -1)
              .replace(/&/g, '&amp;')
              .replace(/</g, '&lt;')
              .replace(/>/g, '&gt;');
            return `<code v-pre>${inner}</code>`;
          }
          return part;
        }
        return part.replace(/\{\{/g, '&#123;&#123;').replace(/\}\}/g, '&#125;&#125;');
      })
      .join('');

    out.push(updated);
  }

  return out.join('\n');
}

fs.rmSync(dstDocsDir, { recursive: true, force: true });
fs.mkdirSync(dstDocsDir, { recursive: true });

if (!fs.existsSync(srcDocsDir)) {
  fs.writeFileSync(path.join(dstDocsDir, '_sidebar.json'), '[]\n', 'utf8');
  process.exit(0);
}

const docFiles = fs
  .readdirSync(srcDocsDir, { withFileTypes: true })
  .filter((entry) => entry.isFile() && entry.name.endsWith('.md'))
  .map((entry) => entry.name);

const sidebarItems = [];

for (const filename of docFiles) {
  const srcPath = path.join(srcDocsDir, filename);
  const dstPath = path.join(dstDocsDir, filename);
  const raw = fs.readFileSync(srcPath, 'utf8');
  const slug = filename.replace(/\.md$/, '');

  fs.writeFileSync(dstPath, transformMarkdown(raw), 'utf8');

  sidebarItems.push({
    slug,
    text: extractTitle(raw, slug),
    link: `/docs/${slug}`,
  });
}

sidebarItems.sort((a, b) => {
  const ia = PREFERRED_ORDER.indexOf(a.slug);
  const ib = PREFERRED_ORDER.indexOf(b.slug);
  if (ia !== -1 && ib !== -1) return ia - ib;
  if (ia !== -1) return -1;
  if (ib !== -1) return 1;
  return a.slug.localeCompare(b.slug);
});

const cleanSidebar = sidebarItems.map(({ text, link }) => ({ text, link }));
fs.writeFileSync(
  path.join(dstDocsDir, '_sidebar.json'),
  JSON.stringify(cleanSidebar, null, 2) + '\n',
  'utf8'
);

console.log(`Synced ${sidebarItems.length} doc(s) from ../docs into site/docs.`);
