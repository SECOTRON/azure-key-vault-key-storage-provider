// Copies the product docs (../../docs) into this site's content collection and checks that
// docs/sidebar.json and the pages agree. SECOTRON/docs does the same for docs.secotron.eu/ksp.
// UPPERCASE *.md files under docs/ are "moved" stubs for old GitHub links, not pages.
import { cpSync, existsSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join, posix, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = fileURLToPath(new URL('..', import.meta.url));
const src = process.env.KSP_DOCS_DIR ?? join(here, '..', '..', 'docs');
// Where the section is served: '/ksp' here (site base), 'ksp' under src/content/docs in the portal.
const urlBase = process.env.KSP_URL_BASE ?? '/ksp';
const dest = join(here, 'src', 'content', 'docs', ...(process.env.KSP_CONTENT_SUBDIR ? [process.env.KSP_CONTENT_SUBDIR] : []));

const isStub = (p) => /^[A-Z0-9_-]+\.md$/.test(p.split(sep).pop());
rmSync(dest, { recursive: true, force: true });
cpSync(src, dest, {
  recursive: true,
  filter: (p) => !isStub(p) && !p.endsWith('sidebar.json') && !p.endsWith('.drawio'),
});

const pages = [];
const walk = (d) => {
  for (const f of readdirSync(d)) {
    const p = join(d, f);
    if (statSync(p).isDirectory()) walk(p);
    else if (f.endsWith('.md') || f.endsWith('.mdx')) pages.push(relative(dest, p).split(sep).join('/').replace(/\.mdx?$/, ''));
  }
};
walk(dest);

// Relative links between pages (`../setups/x.md#a`, as GitHub renders them) become site URLs
// (`/ksp/setups/x/#a`); images and other files stay relative. Code blocks are left alone.
const toUrl = (page, href) => {
  const [path, hash] = href.split('#');
  const target = posix.normalize(posix.join(posix.dirname(page), path)).replace(/\.mdx?$/, '');
  if (!pages.includes(target)) errors.push(`docs/${page}.md links to ${href}: no such page`);
  const slug = target === 'index' ? '' : `${target.replace(/\/index$/, '')}/`;
  return `${urlBase}/${slug}${hash ? `#${hash}` : ''}`;
};
const errors = [];
for (const page of pages) {
  const file = join(dest, `${page}.md`);
  const parts = readFileSync(file, 'utf8').split(/(^```[\s\S]*?^```)/m);
  for (let i = 0; i < parts.length; i += 2) {
    parts[i] = parts[i].replace(/\]\(((?![a-z]+:|#|\/)[^)\s]+?\.mdx?(?:#[^)\s]*)?)\)/g, (_, href) => `](${toUrl(page, href)})`);
    // Diagrams come in pairs, x.light.svg#gh-light-mode-only and x.dark.svg#gh-dark-mode-only, for
    // GitHub. Astro cannot resolve an image path with a fragment: strip it, as the portal does;
    // src/styles/diagrams.css then shows the variant of the current theme.
    parts[i] = parts[i].replace(/(\]\([^)\s]+?\.(?:dark|light)\.svg)#gh-(?:dark|light)-mode-only\)/g, '$1)');
  }
  writeFileSync(file, parts.join(''));
}

const sidebar = JSON.parse(readFileSync(join(src, 'sidebar.json'), 'utf8'));
const slugs = [];
const collect = (items) => {
  for (const i of items) {
    if (typeof i === 'string') slugs.push(i);
    else if (i.slug) slugs.push(i.slug);
    else if (i.items) collect(i.items);
  }
};
collect(sidebar.items);

for (const s of slugs) if (!pages.includes(s)) errors.push(`sidebar.json lists '${s}', but docs/${s}.md does not exist`);
for (const p of pages) if (!slugs.includes(p)) errors.push(`docs/${p}.md is not in docs/sidebar.json`);
for (const p of pages) {
  const text = readFileSync(join(dest, `${p}.md`), 'utf8');
  const fm = text.match(/^---\n([\s\S]*?)\n---\n/);
  if (!fm || !/^title: /m.test(fm[1]) || !/^description: /m.test(fm[1])) errors.push(`docs/${p}.md needs frontmatter with title and description`);
  else if (/^# /m.test(text.slice(fm[0].length).replace(/^```[\s\S]*?^```/gm, ''))) errors.push(`docs/${p}.md has a '# ' heading: the title comes from the frontmatter`);
}
if (errors.length) {
  console.error(errors.map((e) => `error: ${e}`).join('\n'));
  process.exit(1);
}
console.log(`${pages.length} pages from ${src}, sidebar consistent`);
if (!existsSync(join(dest, 'index.md'))) process.exit(1);
