import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitepress';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const sidebarPath = path.resolve(__dirname, '../docs/_sidebar.json');

function loadSyncedDocsSidebar() {
  try {
    if (fs.existsSync(sidebarPath)) {
      return JSON.parse(fs.readFileSync(sidebarPath, 'utf8'));
    }
  } catch {
    // Fall back to empty sidebar if docs have not been synced yet.
  }
  return [];
}

export default defineConfig({
  title: 'agentrunner',
  description:
    'Self-hosted agentic GitHub Actions runners on Kubernetes with ARC v2, native sidecar isolation, and a 5-stage autonomous PR loop.',
  cleanUrls: true,
  ignoreDeadLinks: true,

  head: [
    ['link', { rel: 'icon', type: 'image/svg+xml', href: '/logo.svg' }],
    ['meta', { property: 'og:type', content: 'website' }],
    ['meta', { property: 'og:title', content: 'agentrunner' }],
    [
      'meta',
      {
        property: 'og:description',
        content:
          'Self-hosted agentic GitHub Actions runners on Kubernetes with ARC v2 and a policy-gated 5-stage autonomous loop.',
      },
    ],
    ['meta', { property: 'og:url', content: 'https://agentrunner.wrossmorrow.org' }],
  ],

  themeConfig: {
    logo: '/logo.svg',

    nav: [
      { text: 'Tutorials', link: '/tutorials/00-prerequisites' },
      { text: 'Quickstart', link: '/guide/quickstart' },
      { text: 'Deploy', link: '/guide/deploy' },
      { text: 'Autonomous Loop', link: '/guide/autonomous-loop' },
      { text: 'Docs', link: '/docs/REUSABLE_WORKFLOWS' },
      { text: 'GitHub', link: 'https://github.com/wrossmorrow/github-agent-runner' },
    ],

    sidebar: [
      {
        text: 'Tutorials (Start Here)',
        items: [
          { text: '0. Prerequisites & Cluster Setup', link: '/tutorials/00-prerequisites' },
          { text: '1. Your First PR Review Bot', link: '/tutorials/01-first-review-bot' },
          { text: '2. Turn On the Autonomous Loop', link: '/tutorials/02-autonomous-loop' },
          { text: '3. Production Security Hardening', link: '/tutorials/03-production-security' },
          { text: '4. Fast Builds & Telemetry', link: '/tutorials/04-fast-builds-and-telemetry' },
        ],
      },
      {
        text: 'Guide',
        items: [
          { text: 'Quickstart', link: '/guide/quickstart' },
          { text: 'Deploying to Kubernetes', link: '/guide/deploy' },
          { text: 'Autonomous Loop', link: '/guide/autonomous-loop' },
        ],
      },
      {
        text: 'Reference Docs',
        items: loadSyncedDocsSidebar(),
      },
    ],

    socialLinks: [
      { icon: 'github', link: 'https://github.com/wrossmorrow/github-agent-runner' },
    ],

    search: {
      provider: 'local',
    },

    footer: {
      message: 'Released under the Apache 2.0 License.',
      copyright: 'wrossmorrow/github-agent-runner',
    },
  },
});
