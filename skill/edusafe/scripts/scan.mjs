// 결정적 스캐너 — 프로젝트 폴더를 훑어 scan.json 을 만든다.
// 외부 의존성 0 (Node 내장 모듈만). 교사가 npm install 없이 실행한다 (spec REQ-4.2).
//
//   node edusafe/scripts/scan.mjs <projectRoot> [outPath]
//
// 기본 outPath 는 <projectRoot>/edusafe-report/scan.json 이다.
import { readFileSync, writeFileSync, readdirSync, statSync, existsSync, mkdirSync } from 'node:fs'
import { join, extname, resolve, dirname } from 'node:path'
import { createHash } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { rules, projectRules } from '../rules/scan-rules.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))

// spec REQ-5.7 — 포함 확장자
export const TEXT_EXT = [
  '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.html', '.htm', '.css', '.json',
  '.md', '.txt', '.csv', '.env', '.rules', '.sql', '.yml', '.yaml', '.toml',
]

// spec REQ-5.7 · REQ-8.1 — 제외 디렉터리 (edusafe-report/ 포함)
export const EXCLUDED_DIRS = ['node_modules', 'dist', '.next', 'build', 'out', '.git', 'edusafe-report']

const MAX_BYTES = 2 * 1024 * 1024
const SNIPPET_MAX = 200
const SNIPPET_LEAD = 40

// REQ-9.10 — 같은 파일에서 같은 규칙의 hit 은 여기까지만 인용한다. 넘친 건수는 버리지 않고
// hits_truncated 에 남긴다. 상한이 없으면 학생 기록 수만 건이 든 데이터 파일 하나가 scan.json 을
// 수십 MB 로 만들어, 그것을 읽어 판정해야 하는 에이전트가 읽지 못한다.
export const MAX_HITS_PER_RULE_FILE = 20

// REQ-9.5·REQ-9.9 — 마스킹 대상 판정은 이 함수 한 곳에서만 한다.
// 규칙마다 손으로 확인하면 secretValue 만 붙이고 maskSecret 을 빠뜨린 규칙이
// 시크릿 원문을 scan.json 에 그대로 남긴다.
export const mustMask = (rule) => Boolean(rule.maskSecret || rule.secretValue)

// REQ-7.11 — 앞 6자 + ****
export const maskValue = (value) => value.slice(0, 6) + '****'

// REQ-9.5 — 마스킹 대상은 hit 을 만든 규칙의 매치만이 아니라 인용 안에 나타난
// 모든 시크릿 규칙의 매치다. rrn-field·nextpublic-secret·vite-env-secret 처럼
// 값이 아니라 이름을 매치하는 규칙이 있어서, 그 매치만 가리면 같은 줄의
// 주민등록번호·키가 그대로 남는다. 스택 필터는 적용하지 않는다 —
// 마스킹은 판정이 아니라 유출 방지라서 스택이 달라도 가려야 한다.
const MASK_PATTERNS = rules.filter((r) => mustMask(r) && r.pattern)

// 값의 끝을 알리는 문자. 매치 뒤에 이어지는 값을 여기까지 함께 가린다 —
// 패턴이 이름만 매치하거나(VITE_API_SECRET=sk-live-…) 값의 앞부분만 매치해도
// (supabase-service-role 의 eyJ… 는 JWT 의 첫 점에서 멈춘다) 뒤에 원문이 남기 때문이다.
const VALUE_STOP = /[\s'"`,;)\]}]/

// 규칙별로 순차 치환하지 않는다. 앞 규칙이 만든 **** 가 뒤 규칙의 매치를 가려 놓치기 때문에,
// 원본에서 모든 매치 구간을 먼저 모으고 값 끝까지 넓힌 뒤 겹치는 구간을 합쳐 한 번에 치환한다.
// 매치 뒤에 이어지는 값의 끝을 찾는다.
// ① 매치에 바로 붙은 연속 문자 (VITE_API_SECRET=sk-live-…)
// ② 공백을 사이에 둔 대입값 (VITE_API_SECRET = "…" · { NEXT_PUBLIC_AI_TOKEN: "…" })
//    — ① 만으로는 등호 앞 공백에서 멈춰 값이 그대로 남는다(리뷰 발견 1, node 로 실측).
//
// 한 줄에 매치가 많으면 같은 구간을 매치마다 다시 훑게 된다 (값 끝 문자가 없는 20만 자 한 줄에
// 매치 5천 개 → 6초). 한 규칙의 매치는 앞에서 뒤로 나오므로, 직전에 훑은 구간 [from, to] 를
// 기억해 두고 그 안에서 시작하는 탐색은 같은 끝을 바로 돌려준다.
function scanMemo(text, stops) {
  let seenFrom = -1
  let seenTo = -1
  return (from) => {
    if (from >= seenFrom && from <= seenTo) return seenTo
    let end = from
    while (end < text.length && !stops(text[end])) end += 1
    seenFrom = from
    seenTo = end
    return end
  }
}

function valueEndFinder(text) {
  // ① 은 대입 기호에서도 멈춘다. 여기서 `:` 를 삼켜 버리면 ② 가 대입을 알아보지 못해
  //    { NEXT_PUBLIC_AI_TOKEN: "…" } 형태의 값이 그대로 남는다.
  const attachedEnd = scanMemo(text, (ch) => VALUE_STOP.test(ch) || ch === '=' || ch === ':')
  const bareValueEnd = scanMemo(text, (ch) => VALUE_STOP.test(ch))

  // ① 의 끝이 같으면 ② 도 같다 — 붙어 있는 매치들이 뒤따르는 공백을 저마다 다시 세지 않게 한다.
  let lastEnd = -1
  let lastResult = -1
  const remember = (end, result) => { lastEnd = end; lastResult = result; return result }

  return (from) => {
    const end = attachedEnd(from)
    if (end === lastEnd) return lastResult

    let probe = end
    while (probe < text.length && /\s/.test(text[probe])) probe += 1
    if (probe >= text.length || (text[probe] !== '=' && text[probe] !== ':')) return remember(end, end)

    probe += 1
    while (probe < text.length && /\s/.test(text[probe])) probe += 1
    const quote = text[probe]
    if (quote === '"' || quote === "'" || quote === '`') {
      const close = text.indexOf(quote, probe + 1)
      return remember(end, close === -1 ? text.length : close + 1) // 닫는 따옴표까지 포함
    }
    return remember(end, bareValueEnd(probe))
  }
}

// 가릴 구간 [시작, 끝) 목록 — 시작 순으로 정렬되어 있고 서로 겹치지 않는다.
function maskSpans(text) {
  const spans = []
  const endOfValue = valueEndFinder(text)
  for (const rule of MASK_PATTERNS) {
    const flags = rule.pattern.flags.includes('g') ? rule.pattern.flags : rule.pattern.flags + 'g'
    const re = new RegExp(rule.pattern.source, flags)
    let m
    while ((m = re.exec(text)) !== null) {
      if (m[0] === '') { re.lastIndex += 1; continue }
      spans.push([m.index, endOfValue(m.index + m[0].length)])
    }
  }
  spans.sort((a, b) => a[0] - b[0] || a[1] - b[1])
  const merged = []
  for (const span of spans) {
    const last = merged[merged.length - 1]
    if (last && span[0] <= last[1]) last[1] = Math.max(last[1], span[1])
    else merged.push([span[0], span[1]])
  }
  return merged
}

function applyMask(text, spans) {
  if (spans.length === 0) return text
  let out = ''
  let cursor = 0
  for (const [from, to] of spans) {
    out += text.slice(cursor, from) + maskValue(text.slice(from, to))
    cursor = to
  }
  return out + text.slice(cursor)
}

export function maskSecrets(text) {
  return applyMask(text, maskSpans(text))
}

// 한 줄을 한 번만 가리고, 원문 위치를 가린 문장 위치로 옮기는 표를 함께 만든다.
// hit 마다 줄 전체를 다시 가리면 (hit 수 × 줄 길이 × 마스킹 규칙 수) 만큼 일을 한다 —
// 학생 기록 수천 건이 한 줄에 든 JSON 하나로 스캔이 몇 분씩 멈춘다(실측: 100건 6KB 에 17초).
export function maskLine(text) {
  const spans = maskSpans(text)
  // shifts[i] = i 번째 구간까지 가렸을 때 뒤따르는 글자가 밀린 거리(음수면 당겨짐)
  const shifts = []
  let shift = 0
  for (const [from, to] of spans) {
    shift += maskValue(text.slice(from, to)).length - (to - from)
    shifts.push(shift)
  }
  return { masked: applyMask(text, spans), spans, shifts }
}

// 원문 offset 이 가린 문장에서 어디인지. 가린 구간 안쪽이면 구간 시작에서 같은 거리만큼
// 들어간 곳으로 보되, 가린 뒤의 길이(6자 + ****)를 넘지 않게 한다.
function maskedOffset({ spans, shifts }, offset) {
  // 시작이 offset 이하인 마지막 구간을 이분 탐색으로 찾는다
  let low = 0
  let high = spans.length
  while (low < high) {
    const mid = (low + high) >> 1
    if (spans[mid][0] <= offset) low = mid + 1
    else high = mid
  }
  const index = low - 1
  if (index < 0) return offset
  const before = index > 0 ? shifts[index - 1] : 0
  const [from, to] = spans[index]
  if (offset >= to) return offset + shifts[index]
  const maskedLength = to - from + shifts[index] - before
  return from + before + Math.min(offset - from, maskedLength)
}

// REQ-7.14 — 문서 파일 여부
export function isDocumentation(relPath) {
  const lower = relPath.toLowerCase()
  const ext = extname(lower)
  if (ext === '.md' || ext === '.txt') return true
  return lower.includes('docs/') || lower.includes('.claude/') || lower.includes('.agents/')
}

// 압축 판정: 500자를 넘는 줄이 있고, 파일 전체 줄 수가 (파일 크기 / 200) 미만
export function isMinified(text, byteLength) {
  const lines = text.split('\n')
  return lines.some((l) => l.length > 500) && lines.length < byteLength / 200
}

const isIncludedName = (name) => {
  if (name === '.env' || name.startsWith('.env.')) return true
  return TEXT_EXT.includes(extname(name).toLowerCase())
}

// 0단계 스택 감지. 아무 신호도 없으면 빈 배열을 돌려준다 —
// 빈 폴더를 ["html"] 로 단정하면 미지원 프로젝트가 지원 스택으로 오인된다 (REQ-9.3).
export function detectStacks(root, files = []) {
  const stacks = new Set()
  const there = (p) => existsSync(join(root, p))
  let pkg = null
  try { pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) } catch { pkg = null }
  const deps = pkg ? { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) } : {}
  const has = (n) => Object.prototype.hasOwnProperty.call(deps, n)

  if (has('next')) stacks.add('nextjs')
  if (has('vite')) stacks.add('vite-react')
  if (has('react') && !has('vite') && !has('next')) stacks.add('vite-react')
  if (there('firebase.json') || there('firestore.rules') || there('database.rules.json')) stacks.add('firebase')
  // 리뷰 발견 3 — 설정 파일 없이 SDK 만 쓰는 앱이 흔하고, 바로 그 경우가
  // "Firebase 를 쓰는데 보안 규칙 파일이 없다"를 알려야 하는 대표 사례다.
  // 파일 존재만 보면 no-rules-file·firebase-no-appcheck 가 도달 불가능해진다.
  if (has('firebase') || files.some((f) => /initializeApp\s*\(/.test(f.text))) stacks.add('firebase')
  if (there('supabase') || has('@supabase/supabase-js')) stacks.add('supabase')
  if (files.some((f) => /\.html?$/i.test(f.path))) stacks.add('html')
  return [...stacks]
}

// 폴더 순회. 건너뛴 파일은 사유를 서로 구분되는 문자열로 남긴다 (REQ-9.8).
// 제외 디렉터리는 내려가지 않고 그 디렉터리 자체를 한 줄로 기록한다.
function walk(root) {
  const files = []
  const skipped = []

  const visit = (absDir, relDir) => {
    let entries
    try { entries = readdirSync(absDir, { withFileTypes: true }) } catch {
      skipped.push({ path: relDir || '.', reason: 'read-error' })
      return
    }
    for (const e of [...entries].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
      const abs = join(absDir, e.name)
      const rel = relDir ? `${relDir}/${e.name}` : e.name

      if (e.isSymbolicLink()) { skipped.push({ path: rel, reason: 'symlink' }); continue }
      if (e.isDirectory()) {
        if (EXCLUDED_DIRS.includes(e.name)) { skipped.push({ path: rel, reason: 'excluded-dir' }); continue }
        visit(abs, rel)
        continue
      }
      if (!e.isFile()) continue
      if (!isIncludedName(e.name)) { skipped.push({ path: rel, reason: 'unsupported-extension' }); continue }

      let size
      try { size = statSync(abs).size } catch { skipped.push({ path: rel, reason: 'read-error' }); continue }
      if (size > MAX_BYTES) { skipped.push({ path: rel, reason: 'too-large' }); continue }

      let buf
      try { buf = readFileSync(abs) } catch { skipped.push({ path: rel, reason: 'read-error' }); continue }
      if (buf.subarray(0, 8192).includes(0)) { skipped.push({ path: rel, reason: 'binary' }); continue }

      const text = buf.toString('utf8')
      files.push({
        path: rel,
        text,
        sha256: createHash('sha256').update(buf).digest('hex'),
        minified: isMinified(text, buf.length),
      })
    }
  }

  visit(root, '')
  return { files, skipped }
}

// 줄 전체를 먼저 마스킹한 뒤 창을 잘라낸다. 창을 먼저 자르면 경계에 걸친 시크릿이
// 잘려 패턴에 걸리지 않고 조각이 그대로 남는다.
function buildSnippet(line, offsetInLine) {
  if (line.masked.length <= SNIPPET_MAX) return line.masked
  const from = Math.max(0, maskedOffset(line, offsetInLine) - SNIPPET_LEAD)
  return line.masked.slice(from, from + SNIPPET_MAX)
}

export function scanProject(root) {
  const absRoot = resolve(root)
  const { files, skipped } = walk(absRoot)
  const allPaths = [...files.map((f) => f.path), ...skipped.map((s) => s.path)]
  const stacks = detectStacks(absRoot, files)

  // REQ-9.3 스택 필터 — 패턴 규칙과 프로젝트 규칙 모두에 적용한다
  const inStack = (r) => r.stacks === 'all' || r.stacks.some((s) => stacks.includes(s))
  const activePattern = rules.filter(inStack)
  const activeProject = projectRules.filter(inStack)

  const hits = []
  // REQ-9.10 — 인용 상한을 넘은 (규칙, 파일) 조합과 실제 건수
  const truncated = []
  const noteTruncated = (rule, file, total) => {
    if (total <= MAX_HITS_PER_RULE_FILE) return
    truncated.push({
      rule: rule.id, file, total, kept: MAX_HITS_PER_RULE_FILE,
      documentation: isDocumentation(file),
    })
  }

  for (const file of files) {
    // spec §9 — 패턴 규칙은 파일을 "한 줄씩" 훑는다.
    // 파일 전체에 한 번에 적용하면 ^·$ 앵커가 파일 경계를 뜻하게 되어,
    // admin-data-columns 처럼 줄 단위 앵커를 쓰는 규칙이 마지막 줄에서만 맞는다(픽스처로 실측).
    const lines = file.text.split('\n').map((l) => l.replace(/\r$/, ''))
    // 줄마다 마스킹 결과를 한 번만 만든다 (hit 이 난 줄만)
    const maskedLines = new Map()
    const maskedLineAt = (n) => {
      let line = maskedLines.get(n)
      if (line === undefined) { line = maskLine(lines[n]); maskedLines.set(n, line) }
      return line
    }

    for (const rule of activePattern) {
      // REQ-9.6 — 압축 파일에서는 scanMinified 규칙만 돌린다
      if (file.minified && !rule.scanMinified) continue

      const re = new RegExp(rule.pattern.source, rule.pattern.flags)
      let total = 0
      for (let n = 0; n < lines.length; n++) {
        const text = lines[n]
        if (rule.excludeLine && rule.excludeLine.test(text)) continue
        re.lastIndex = 0
        let m
        while ((m = re.exec(text)) !== null) {
          if (m[0] === '') { re.lastIndex += 1; continue }
          total += 1
          // 상한을 넘으면 세기만 한다 (인용을 만들지 않으므로 줄을 가리는 일도 하지 않는다)
          if (total <= MAX_HITS_PER_RULE_FILE) {
            hits.push({
              rule: rule.id, item: rule.item, subcheck: rule.subcheck, severity: rule.severity,
              file: file.path, line: n + 1,
              snippet: buildSnippet(maskedLineAt(n), m.index),
              documentation: isDocumentation(file.path),
            })
          }
          if (!re.global) break
        }
      }
      noteTruncated(rule, file.path, total)
    }
  }

  // 프로젝트 규칙은 파일 순회가 끝난 뒤 한 번씩 부른다
  const plainFiles = files.map((f) => ({ path: f.path, text: f.text }))
  for (const rule of activeProject) {
    const totals = new Map() // 파일 → 이 규칙의 건수
    for (const found of rule.check(plainFiles, allPaths) || []) {
      const file = String(found.file)
      const total = (totals.get(file) || 0) + 1
      totals.set(file, total)
      if (total > MAX_HITS_PER_RULE_FILE) continue
      hits.push({
        rule: rule.id, item: rule.item, subcheck: rule.subcheck, severity: rule.severity,
        file: found.file, line: found.line,
        snippet: maskSecrets(String(found.snippet)).slice(0, SNIPPET_MAX),
        documentation: isDocumentation(file),
      })
    }
    for (const [file, total] of totals) noteTruncated(rule, file, total)
  }

  let version = null
  try { version = JSON.parse(readFileSync(join(HERE, '../rules/version.json'), 'utf8')).edusafe_version } catch { version = null }

  return {
    version,
    scanned_at: new Date().toISOString(),
    root: absRoot,
    stacks_detected: stacks,
    files_scanned: files.length,
    files: files.map((f) => ({ path: f.path, sha256: f.sha256, minified: f.minified })),
    files_skipped: skipped,
    extensions: TEXT_EXT,
    excluded_dirs: EXCLUDED_DIRS,
    // REQ-9.4 — 이번 실행에서 실제로 돌린 규칙 id 목록.
    // 부재 증명 항목의 negative_scan 근거가 이 목록을 인용한다.
    rules_run: [...activePattern.map((r) => r.id), ...activeProject.map((r) => r.id)],
    hits,
    // REQ-9.10 — 인용 상한을 넘은 조합. 건수를 물을 때는 hits 의 개수가 아니라 여기의 total 을 쓴다.
    hits_truncated: truncated,
  }
}

// 인용하지 않은 것까지 합친 실제 hit 수 (REQ-9.10)
export function totalHits(scan) {
  const omitted = (Array.isArray(scan.hits_truncated) ? scan.hits_truncated : [])
    .reduce((sum, t) => sum + (t.total - t.kept), 0)
  return scan.hits.length + omitted
}

function main(argv) {
  const root = argv[0]
  if (!root) {
    console.error('사용법: node scan.mjs <projectRoot> [outPath]')
    process.exit(2)
  }
  const out = argv[1] ? resolve(argv[1]) : join(resolve(root), 'edusafe-report', 'scan.json')
  const result = scanProject(root)
  mkdirSync(dirname(out), { recursive: true })
  writeFileSync(out, JSON.stringify(result, null, 2) + '\n')
  console.log(`스캔 완료: 파일 ${result.files_scanned}개 · 규칙 ${result.rules_run.length}개 · hit ${totalHits(result)}건`)
  if (result.hits_truncated.length > 0) {
    console.log(`  같은 파일·같은 규칙의 hit 은 ${MAX_HITS_PER_RULE_FILE}건까지만 인용했습니다 — 인용 ${result.hits.length}건, 나머지는 hits_truncated 에 건수로 남겼습니다`)
  }
  console.log(`결과: ${out}`)
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2))
}
