// Standalone build of the KSP docs section, served under /ksp like on docs.secotron.eu.
// A CI check only: it proves the pages, links, frontmatter and sidebar build in Starlight.
import { readFileSync } from 'node:fs';
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import mermaid from 'astro-mermaid';
import starlightLinksValidator from 'starlight-links-validator';

const base = '/ksp';
const sidebarJson = JSON.parse(readFileSync(new URL('../../docs/sidebar.json', import.meta.url), 'utf8'));
// docs/sidebar.json slugs are relative to docs/; here the section is the site root.
const slug = (s) => (s === 'index' ? '' : s.replace(/\/index$/, ''));
const toItem = (i) =>
  typeof i === 'string' ? { slug: slug(i) }
  : i.items ? { label: i.label, items: i.items.map(toItem) }
  : { ...i, slug: slug(i.slug) };

export default defineConfig({
  site: 'https://docs.secotron.eu',
  base,
  trailingSlash: 'always',
  integrations: [
    mermaid({ autoTheme: true }),
    starlight({
      title: 'SECOTRON Docs',
      customCss: ['./src/styles/diagrams.css'],
      sidebar: sidebarJson.items.map(toItem),
      plugins: [starlightLinksValidator()],
    }),
  ],
});
