import { defineConfig, type DefaultTheme } from 'vitepress'
import { withMermaid } from 'vitepress-plugin-mermaid'
import { katexPlugin, tableCodeWrapPlugin } from './katex-plugin'
import rawSections from './nav-sections.json'

interface DocNavItem {
  text: { zh: string; en: string }
  link: string
}

interface DocSection {
  text: { zh: string; en: string }
  collapsed: boolean
  items: DocNavItem[]
}

const DOC_SECTIONS = rawSections as DocSection[]

function localizeLink(locale: 'zh' | 'en', link: string): string {
  return locale === 'en' ? `/en${link}` : link
}

function buildNav(locale: 'zh' | 'en'): DefaultTheme.NavItem[] {
  return DOC_SECTIONS.map((section) => ({
    text: section.text[locale],
    items: section.items.map((item) => ({
      text: item.text[locale],
      link: localizeLink(locale, item.link),
    })),
  }))
}

function buildSidebar(locale: 'zh' | 'en'): DefaultTheme.SidebarItem[] {
  return DOC_SECTIONS.map((section) => ({
    text: section.text[locale],
    collapsed: section.collapsed,
    items: section.items.map((item) => ({
      text: item.text[locale],
      link: localizeLink(locale, item.link),
    })),
  }))
}

export default withMermaid(
  defineConfig({
    base: '/WebRTC-Gateway/',
    cleanUrls: true,
    lastUpdated: true,

    markdown: {
      config(md) {
        md.use(katexPlugin)
        md.use(tableCodeWrapPlugin)
      },
    },

    // Exclude single-version release notes from VitePress routes to protect release.yml pipeline
    srcExclude: ['**/RELEASE_NOTES.md'],

    head: [
      ['link', { rel: 'icon', type: 'image/svg+xml', href: '/WebRTC-Gateway/logo.svg' }],
      ['meta', { name: 'theme-color', content: '#38bdf8' }],
      ['meta', { property: 'og:type', content: 'website' }],
      ['meta', { property: 'og:title', content: 'WebRTC Gateway - 浏览器零客户端 P2P 内网穿透网关' }],
      ['meta', { property: 'og:description', content: '无需安装客户端或插件，使用标准浏览器经 WebRTC P2P 直连访问内网 Web 服务、NAS 与私有云。' }],
    ],

    locales: {
      root: {
        label: '简体中文',
        lang: 'zh-CN',
        title: 'WebRTC Gateway',
        description: '浏览器零客户端 P2P 内网穿透网关',
        themeConfig: {
          logo: '/logo.svg',
          siteTitle: 'WebRTC Gateway',

          nav: buildNav('zh'),
          sidebar: buildSidebar('zh'),

          docFooter: {
            prev: '上一篇',
            next: '下一篇',
          },

          outline: {
            level: [2, 3],
            label: '本页目录',
          },

          lastUpdated: {
            text: '最后更新于',
          },

          footer: {
            message: '遵循 MIT License 开源 · 赞助支持：<a href="https://afdian.com/a/BeingNoAbility" target="_blank" rel="noopener noreferrer">爱发电</a> / <a href="https://ko-fi.com/beingnoability" target="_blank" rel="noopener noreferrer">Ko-fi</a>',
            copyright: 'Copyright © 2026 Zero-Client P2P WebRTC Gateway Authors',
          },
        },
      },

      en: {
        label: 'English',
        lang: 'en-US',
        link: '/en/',
        title: 'WebRTC Gateway',
        description: 'Zero-Client P2P WebRTC Intranet Penetration Gateway',
        themeConfig: {
          logo: '/logo.svg',
          siteTitle: 'WebRTC Gateway',

          nav: buildNav('en'),
          sidebar: buildSidebar('en'),

          docFooter: {
            prev: 'Previous Page',
            next: 'Next Page',
          },

          outline: {
            level: [2, 3],
            label: 'On this page',
          },

          lastUpdated: {
            text: 'Last updated',
          },

          footer: {
            message: 'Released under the MIT License · Sponsor via <a href="https://ko-fi.com/beingnoability" target="_blank" rel="noopener noreferrer">Ko-fi</a> or <a href="https://afdian.com/a/BeingNoAbility" target="_blank" rel="noopener noreferrer">Afdian</a>',
            copyright: 'Copyright © 2026 Zero-Client P2P WebRTC Gateway Authors',
          },
        },
      },
    },

    themeConfig: {
      search: {
        provider: 'local',
        options: {
          locales: {
            root: {
              translations: {
                button: {
                  buttonText: '搜索文档',
                  buttonAriaLabel: '搜索文档',
                },
                modal: {
                  noResultsText: '无法找到相关结果',
                  resetButtonTitle: '清除查询条件',
                  footer: {
                    selectText: '选择',
                    navigateText: '切换',
                    closeText: '关闭',
                  },
                },
              },
            },
            en: {
              translations: {
                button: {
                  buttonText: 'Search Docs',
                  buttonAriaLabel: 'Search Docs',
                },
                modal: {
                  noResultsText: 'No results found',
                  resetButtonTitle: 'Clear query',
                  footer: {
                    selectText: 'Select',
                    navigateText: 'Navigate',
                    closeText: 'Close',
                  },
                },
              },
            },
          },
        },
      },

      socialLinks: [
        { icon: 'github', link: 'https://github.com/BeingNoAbility/WebRTC-Gateway' },
      ],

      footer: {
        message: 'Released under the MIT License.',
        copyright: 'Copyright © 2026 Zero-Client P2P WebRTC Gateway Authors',
      },
    },

    mermaid: {},
  })
)
