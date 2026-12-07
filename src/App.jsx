import { Component, lazy, Suspense, useEffect, useState } from 'react'
import AboutPage from './components/AboutPage.jsx'

// 첫 화면(소개)만 처음 스크립트에 넣고, 나머지 화면은 열 때 내려받는다 — 심사 화면 하나가 소개 화면
// 전체보다 크다. 첫 화면이 그려진 뒤 한가할 때 미리 받아 두므로 탭을 눌렀을 때 기다림은 거의 없다.
const PAGE_LOADERS = {
  skill: () => import('./components/SkillPage.jsx'),
  review: () => import('./components/ReviewMode.jsx'),
  security: () => import('./components/SecurityAuditPage.jsx'),
  ledger: () => import('./components/ReviewLedger.jsx'),
}
const PAGES = Object.fromEntries(Object.entries(PAGE_LOADERS).map(([key, load]) => [key, lazy(load)]))

const preloadPage = (key) => { PAGE_LOADERS[key]?.().catch(() => { /* 실제로 열 때 다시 시도하고, 실패하면 그때 알린다 */ }) }

// 화면 스크립트를 받지 못했을 때(오프라인, 새 버전 배포 뒤 열려 있던 옛 화면) 앱 전체가 빈 화면이 되지 않게 한다.
class PageLoadBoundary extends Component {
  state = { failed: false }

  static getDerivedStateFromError() {
    return { failed: true }
  }

  render() {
    if (!this.state.failed) return this.props.children
    return (
      <div role="alert">
        <p>화면을 불러오지 못했어요. 네트워크를 확인한 뒤 새로 고쳐 주세요.</p>
        <p><button type="button" className="btn-secondary" onClick={() => window.location.reload()}>새로 고침</button></p>
      </div>
    )
  }
}

// 순서가 곧 흐름이다 — 교사가 먼저 스스로 점검하고(스킬), 그다음 심사를 받는다.
// 세 도구는 앱의 일생(만들 때·인증할 때·운영할 때)에 하나씩이고, 도구마다 색이 고정이다.
const TABS = [
  { key: 'about', icon: '🏠', label: '소개', tone: 'home' },
  { key: 'skill', icon: '🧰', label: '스킬', note: '만들 때, 거울', tone: 'skill' },
  { key: 'review', icon: '⚖️', label: '심사', note: '인증할 때, 저울', tone: 'review' },
  { key: 'security', icon: '🔎', label: 'URL 검사', note: '운영할 때, 검진', tone: 'url' },
  { key: 'ledger', icon: '📚', label: '심사 기록', tone: 'home' },
]

// 화면마다 주소가 있다 (#skill · #review · #security · #ledger) — 링크로 바로 열고, 뒤로 가기로 돌아온다.
const VIEW_KEYS = new Set(TABS.map((t) => t.key))
const viewFromHash = () => {
  if (typeof window === 'undefined') return 'about'
  const key = window.location.hash.slice(1)
  return VIEW_KEYS.has(key) ? key : 'about'
}

export default function App() {
  const [view, setViewState] = useState(viewFromHash)

  useEffect(() => {
    const onHashChange = () => setViewState(viewFromHash())
    window.addEventListener('hashchange', onHashChange)
    return () => window.removeEventListener('hashchange', onHashChange)
  }, [])

  // 첫 화면이 그려진 뒤 한가할 때 나머지 화면을 미리 받는다 (데이터 절약 모드에서는 받지 않는다).
  useEffect(() => {
    if (navigator.connection?.saveData) return undefined
    const preloadAll = () => Object.keys(PAGE_LOADERS).forEach(preloadPage)
    if (typeof window.requestIdleCallback === 'function') {
      const id = window.requestIdleCallback(preloadAll, { timeout: 4000 })
      return () => window.cancelIdleCallback(id)
    }
    const id = window.setTimeout(preloadAll, 1500)
    return () => window.clearTimeout(id)
  }, [])

  const Page = PAGES[view]

  const setView = (key) => {
    const hash = key === 'about' ? '' : `#${key}`
    if (window.location.hash !== hash) window.history.pushState(null, '', `${window.location.pathname}${window.location.search}${hash}`)
    setViewState(key)
    window.scrollTo(0, 0)
  }

  return (
    <div className="app">
      <header className="header">
        <button type="button" className="logo" onClick={() => setView('about')}>
          <span className="logo-mark" aria-hidden="true">🛡️</span>
          <span className="logo-text">
            <strong>에듀 세이프</strong>
            <span className="logo-sub">교사 제작 앱 심사·검수 시스템</span>
          </span>
        </button>
        <nav className="tabs" aria-label="주 메뉴">
          {TABS.map((t) => (
            <button
              type="button"
              key={t.key}
              className={`tab tone-${t.tone}${view === t.key ? ' active' : ''}`}
              aria-pressed={view === t.key}
              onClick={() => setView(t.key)}
              onPointerEnter={() => preloadPage(t.key)}
              onFocus={() => preloadPage(t.key)}
            >
              <span className="tab-icon" aria-hidden="true">{t.icon}</span>
              <span className="tab-text">
                <span className="tab-label">{t.label}</span>
                {t.note && <small className="tab-note">{t.note}</small>}
              </span>
            </button>
          ))}
        </nav>
      </header>

      {/* 앱 화면은 어두운 유리 패널, 인쇄해 제출하는 문서(보고서·요청서·검사 결과)만 흰 종이 */}
      <main className="main">
        {view === 'about' ? (
          <AboutPage onStart={() => setView('review')} onGo={setView} />
        ) : (
          <div className={`sheet tone-${TABS.find((t) => t.key === view)?.tone || 'home'}`}>
            {/* key: 실패한 화면에서 다른 탭으로 옮기면 경계를 새로 만들어 다시 시도한다 */}
            <PageLoadBoundary key={view}>
              <Suspense fallback={<p className="hint" role="status">화면을 불러오는 중…</p>}>
                <Page />
              </Suspense>
            </PageLoadBoundary>
          </div>
        )}
      </main>

      <footer className="footer">
        에듀 세이프 — AI 판정은 초안이며 최종 판정 권한은 심사자에게 있습니다. · 도전형 해커톤 출품작 (팀 「우매함의 봉우리」 — 덕수고 김용훈, 증산중 서호성, 명지중 이승열)
      </footer>
    </div>
  )
}
